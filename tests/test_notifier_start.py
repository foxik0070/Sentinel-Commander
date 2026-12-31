"""Waiting messages and the sign of life go out from the start of the server, not from the first new message."""
import unittest
from unittest.mock import MagicMock, patch

from sentinel import chat_service, notifier


class _Enough(Exception):
    pass


class TestNotifierStart(unittest.TestCase):
    def test_the_server_starts_the_thread(self):
        with patch.object(notifier, "start") as start, patch.object(chat_service.utils, "mqtt_manager") as mqtt:
            mqtt.start.side_effect = _Enough
            with self.assertRaises(_Enough):
                chat_service.ChatService.run(MagicMock())
        start.assert_called_once_with()

    def test_only_one_thread_and_a_dead_one_is_replaced(self):
        with patch.object(notifier, "_retry_thread", None), patch.object(notifier.threading, "Thread") as thread:
            notifier.start()
            notifier.start()
            self.assertEqual(thread.call_count, 1)
            thread.return_value.is_alive.return_value = False
            notifier.start()
            self.assertEqual(thread.call_count, 2)
