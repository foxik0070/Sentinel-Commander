"""MQTT over TLS is optional, verifies the broker by default and never falls back to plaintext."""
import os
import ssl
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, utils


class TestMqttTls(unittest.TestCase):
    def start(self, **settings):
        values = dict({"MQTT_ENABLED": True, "MQTT_HOST": "broker.example.org", "MQTT_PORT": 8883,
                       "MQTT_TLS": False, "MQTT_TLS_CA": "", "MQTT_TLS_VERIFY": True}, **settings)
        fake = mock.Mock()
        patches = [mock.patch.object(config, k, v, create=True) for k, v in values.items()]
        patches += [mock.patch.object(utils, "mqtt", fake, create=True),
                    mock.patch.object(utils, "MQTT_AVAILABLE", True), mock.patch.object(utils, "log_message")]
        for p in patches:
            p.start()
        try:
            utils.SentinelMqttManager().start()
        finally:
            for p in patches:
                p.stop()
        return fake.Client.return_value

    def context(self, client):
        return client.tls_set_context.call_args[0][0]

    def test_off_by_default(self):
        client = self.start()
        client.tls_set_context.assert_not_called()
        client.connect_async.assert_called_once()

    def test_verifies_the_broker(self):
        client = self.start(MQTT_TLS=True)
        ctx = self.context(client)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        names = [c[0] for c in client.method_calls]
        self.assertLess(names.index("tls_set_context"), names.index("connect_async"))

    def test_own_ca_file(self):
        with mock.patch("ssl.create_default_context") as make:
            self.start(MQTT_TLS=True, MQTT_TLS_CA="/etc/sentinel/mqtt-ca.pem")
        make.assert_called_once_with(cafile="/etc/sentinel/mqtt-ca.pem")

    def test_verification_off_only_when_asked(self):
        ctx = self.context(self.start(MQTT_TLS=True, MQTT_TLS_VERIFY=False))
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)

    def test_bad_ca_does_not_connect_in_plaintext(self):
        client = self.start(MQTT_TLS=True, MQTT_TLS_CA="/nonexistent/ca.pem")
        client.connect_async.assert_not_called()
        client.loop_start.assert_not_called()

    def test_config_values(self):
        with mock.patch.object(config, "MQTT_TLS", False), mock.patch.object(config, "MQTT_TLS_VERIFY", True), \
                mock.patch.object(config, "MQTT_TLS_CA", ""):
            config._apply_mqtt_tls({"tls": True, "ca_file": "/x", "tls_verify": False})
            self.assertEqual((config.MQTT_TLS, config.MQTT_TLS_CA, config.MQTT_TLS_VERIFY), (True, "/x", False))
            config._apply_mqtt_tls({})
            self.assertEqual((config.MQTT_TLS, config.MQTT_TLS_CA, config.MQTT_TLS_VERIFY), (False, "", True))
            for value in ("false", "no", "off", "0", ""):
                config._apply_mqtt_tls({"tls": value})
                self.assertFalse(config.MQTT_TLS, value)
            config._apply_mqtt_tls({"tls": "true"})
            self.assertTrue(config.MQTT_TLS)


if __name__ == "__main__":
    unittest.main()
