import unittest
from unittest.mock import Mock, patch

import lora_bridge


class Board(list):
    def __init__(self, *lines):
        super().__init__(lines)
        self.responses = []

    def readline(self):
        return self.pop(0) if self else None

    def write(self, line):
        self.responses.append(line)


class BridgeTests(unittest.TestCase):
    @patch("lora_bridge.socket.create_connection")
    def test_refusal_and_timeout_then_reopen(self, connect):
        connect.side_effect = [ConnectionRefusedError(), TimeoutError(), Mock()]
        board = Board(b"", b"O", b"O", b"", b"O")
        lora_bridge.relay(board, ("localhost", 1), Mock())
        self.assertEqual(board.responses, [b"C\n", b"C\n", b"A\n"])

    @patch("lora_bridge.socket.create_connection")
    def test_disconnect_timeout_short_header_and_body_then_reopen(self, connect):
        for reads in ([ConnectionResetError()], [TimeoutError()], [b"\0", b""],
                      [b"\0\2", b"x", b""]):
            with self.subTest(reads=reads):
                bad, good = Mock(), Mock()
                bad.recv.side_effect = reads
                good.recv.side_effect = [b"\0", b"\2", b"a", b"b"]
                connect.side_effect = [bad, good]
                board = Board(b"O", b"M 01", b"O", b"M 02", b"C")
                lora_bridge.relay(board, ("localhost", 1), Mock())
                self.assertEqual(board.responses, [b"A\n", b"C\n", b"A\n", b"M 6162\n"])
                bad.close.assert_called_once()
                good.close.assert_called_once()
