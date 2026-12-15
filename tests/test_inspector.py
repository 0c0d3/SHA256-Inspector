#!/usr/bin/env python3
"""Regression tests for btc_stratum_inspector (stdlib unittest only).

Run: python3 -m unittest discover -s tests -v
"""
import importlib.util
import json
import os
import socket
import struct
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, "..", "btc_stratum_inspector.py")

spec = importlib.util.spec_from_file_location("inspector", MODULE_PATH)
insp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(insp)


class EncodingVectors(unittest.TestCase):
    def test_bech32_p2wpkh_bip173(self):
        h160 = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        self.assertEqual(
            insp.encode_segwit("bc", 0, h160),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        )

    def test_bech32m_p2tr_bip350(self):
        prog = bytes.fromhex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )
        self.assertEqual(
            insp.encode_segwit("bc", 1, prog),
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        )

    def test_cashaddr_spec_vector(self):
        h160 = bytes.fromhex("F5BF48B397DAE70BE82B3CCA4793F8EB2B6CDAC9")
        self.assertEqual(
            insp.cashaddr_encode("bitcoincash", 0, h160),
            "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2",
        )

    def test_base58_p2pkh(self):
        h160 = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        self.assertEqual(insp._addr_p2pkh(h160, "BTC", "mainnet"), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")

    def test_witness_commitment_detection(self):
        commitment = "11" * 32
        script = bytes.fromhex("6a24aa21a9ed" + commitment)
        info = insp.decode_script_pubkey(script)
        self.assertEqual(info["type"], "witness_commitment")
        self.assertEqual(info["witness_commitment"], commitment)

    def test_scriptnum_sign(self):
        cases = {"": 0, "01": 1, "7f": 127, "8000": 128, "8001": 384, "ffff": -32767}
        for hx, expected in cases.items():
            self.assertEqual(insp.decode_scriptnum(bytes.fromhex(hx)), expected, hx)

    def test_fmt_coin_units(self):
        self.assertEqual(insp.fmt_coin(123456789, "BTC"), "1.23456789 BTC (123,456,789 sat)")
        self.assertEqual(insp.fmt_coin(123456789, "XEC"), "1234567.89 XEC (123,456,789 sat)")

    def test_detect_coin(self):
        self.assertEqual(insp.detect_coin("solo.ckpool.org", 3336), "BTC")
        self.assertEqual(insp.detect_coin("127.0.0.1", 3333), "BCH")
        self.assertEqual(insp.detect_coin("127.0.0.1", 3334), "BTC")
        self.assertEqual(insp.detect_coin("127.0.0.1", 3335), "DGB")
        self.assertEqual(insp.detect_coin("127.0.0.1", 3336), "XEC")
        self.assertEqual(insp.detect_coin("unknown.example", 9999), "BTC")


class SubscribeParsing(unittest.TestCase):
    def test_normal(self):
        en1, en2 = insp.parse_subscribe_result(
            [[["mining.notify", "sid"]], "e0176c", 8]
        )
        self.assertEqual(en1, bytes.fromhex("e0176c"))
        self.assertEqual(en2, 8)

    def test_invalid_extranonce1(self):
        en1, en2 = insp.parse_subscribe_result([[[]], "zz", 4])
        self.assertIsNone(en1)
        self.assertEqual(en2, 4)

    def test_extranonce2_size_is_clamped(self):
        # A pool must not be able to make us allocate an arbitrary buffer
        # (b"\x00" * size in build_coinbase).
        _, en2 = insp.parse_subscribe_result([[[]], "e0176c", 10 ** 9])
        self.assertLessEqual(en2, 32)
        _, en2_neg = insp.parse_subscribe_result([[[]], "e0176c", -1])
        self.assertGreaterEqual(en2_neg, 0)


class RequestStash(unittest.TestCase):
    def test_request_returns_stashed_response_without_reading_socket(self):
        client = insp.StratumClient(host="127.0.0.1", port=1)

        class FakeSock:
            def sendall(self, data):
                pass

            def settimeout(self, t):
                pass

            def recv(self, n):
                raise AssertionError("recv() called although the response was stashed")

        client.sock = FakeSock()
        client._stash({"id": 1, "result": True, "error": None})
        msg = client.request("mining.authorize", ["w", "x"])
        self.assertEqual(msg["id"], 1)
        self.assertTrue(msg["result"])


class MockPool(unittest.TestCase):
    """End-to-end: a local mock Stratum V1 pool serves one job whose coinbase
    is built by hand; inspect_pool must reconstruct, parse and decode it."""

    def setUp(self):
        self.payout_h160 = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        self.en1 = bytes.fromhex("e0176c")
        self.en2_size = 8
        self.height = 800000
        self.tag = b"test/"

        spk = b"\x76\xa9\x14" + self.payout_h160 + b"\x88\xac"
        height_push = b"\x03" + self.height.to_bytes(3, "little")
        tag_push = bytes([len(self.tag)]) + self.tag
        script_sig_len = len(height_push) + len(self.en1) + self.en2_size + len(tag_push)

        prefix = (
            struct.pack("<i", 1)
            + insp.encode_varint(1)
            + bytes(32)
            + b"\xff\xff\xff\xff"
            + insp.encode_varint(script_sig_len)
            + height_push
        )
        # build_coinbase appends extranonce1 after coinb1, so coinb1 must NOT
        # include it (the old mock double-counted en1 and shifted the tx).
        self.coinb1 = prefix
        self.coinb2 = (
            tag_push
            + b"\xff\xff\xff\xff"
            + insp.encode_varint(1)
            + struct.pack("<Q", 50 * 100_000_000)
            + insp.encode_varint(len(spk))
            + spk
            + b"\x00\x00\x00\x00"
        )

        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def tearDown(self):
        try:
            self.srv.close()
        except OSError:
            pass

    def _serve(self):
        conn, _ = self.srv.accept()
        with conn:
            f = conn.makefile("rwb")

            def read_msg():
                line = f.readline()
                if not line:
                    return None
                return json.loads(line)

            def send_msg(obj):
                f.write((json.dumps(obj) + "\n").encode())
                f.flush()

            while True:
                msg = read_msg()
                if msg is None:
                    return
                if msg.get("method") == "mining.subscribe":
                    send_msg({
                        "id": msg["id"],
                        "result": [[["mining.set_difficulty", "sid1"], ["mining.notify", "sid2"]],
                                   insp.b2h(self.en1), self.en2_size],
                        "error": None,
                    })
                elif msg.get("method") == "mining.authorize":
                    send_msg({"id": msg["id"], "result": True, "error": None})
                    send_msg({
                        "id": None,
                        "method": "mining.notify",
                        "params": [
                            "job-1",
                            "00" * 32,
                            insp.b2h(self.coinb1),
                            insp.b2h(self.coinb2),
                            [],
                            "20000000",
                            "1701f0a3",
                            "6b155dd1",
                            True,
                        ],
                    })

    def test_inspect_pool_end_to_end(self):
        report = insp.inspect_pool(
            host="127.0.0.1",
            port=self.port,
            worker="worker",
            password="x",
            tls=False,
            timeout=5.0,
            debug=False,
            insecure=False,
            network="mainnet",
        )
        self.assertTrue(report.get("ok"), report.get("error"))
        dec = report["coinbase_decoded"]
        self.assertTrue(dec["is_coinbase"])
        self.assertEqual(dec["height"], self.height)
        self.assertEqual(dec["coinbase_tag_utf8"], "test/")
        out = report["coinbase_tx"]["vouts"][0]
        self.assertEqual(out["value_sat"], 50 * 100_000_000)
        self.assertEqual(out["script_pubkey"]["type"], "p2pkh")
        self.assertEqual(out["script_pubkey"]["address"], "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
        self.assertEqual(report["coin"], "BTC")


if __name__ == "__main__":
    unittest.main()
