from __future__ import annotations

import re
import unittest

import bcrypt

from securegate.security import Passwords, SecurityError, Totp, ValidationError, Validator
from securegate.services import AbacService, MacService


class SecurityPrimitiveTests(unittest.TestCase):
    def test_totp_matches_rfc_6238_six_digit_vector(self) -> None:
        totp = Totp()
        self.assertEqual("287082", totp.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59))
        self.assertTrue(totp.verify("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082", 59))
        self.assertFalse(totp.verify("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "000000", 59))

    def test_aes_gcm_round_trip_and_tamper_detection(self) -> None:
        totp = Totp()
        ciphertext, iv, tag = totp.encrypt_secret("JBSWY3DPEHPK3PXP")
        self.assertEqual("JBSWY3DPEHPK3PXP", totp.decrypt_secret(ciphertext, iv, tag))
        with self.assertRaises(SecurityError):
            totp.decrypt_secret(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), iv, tag)

    def test_password_hashes_verify_argon2id_and_php_bcrypt_prefixes(self) -> None:
        password = "DemoPass#2026"
        self.assertTrue(Passwords.verify(Passwords.hash(password), password))
        bcrypt_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        php_hash = bcrypt_hash.replace("$2b$", "$2y$", 1)
        self.assertTrue(Passwords.verify(php_hash, password))
        self.assertFalse(Passwords.verify(php_hash, "wrong-password"))

    def test_password_validation_and_html_escaping(self) -> None:
        self.assertEqual("&lt;script&gt;&quot;x&quot;&lt;/script&gt;", Validator.escape('<script>"x"</script>'))
        with self.assertRaises(ValidationError):
            Validator.password_strength("weak")
        Validator.password_strength("StrongPass#2026")

    def test_mac_read_up_and_write_down_rules(self) -> None:
        mac = MacService.__new__(MacService)
        read_up = mac.evaluate(2, 4, "read")
        self.assertFalse(read_up["allowed"])
        self.assertEqual("no_read_up", read_up["rule"])
        write_down = mac.evaluate(5, 2, "update")
        self.assertFalse(write_down["allowed"])
        self.assertEqual("no_write_down", write_down["rule"])
        allowed = mac.evaluate(4, 2, "update", allow_write_down=True)
        self.assertTrue(allowed["allowed"])

    def test_abac_numeric_and_list_comparisons(self) -> None:
        self.assertTrue(AbacService._compare(4, "gte", "3"))
        self.assertTrue(AbacService._compare("external", "in", "corporate, external"))
        self.assertFalse(AbacService._compare(None, "eq", "anything"))


class FlaskSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from app import app

        cls.app = app
        cls.app.config.update(TESTING=True)

    def test_login_page_and_static_stylesheet_respond(self) -> None:
        client = self.app.test_client()
        response = client.get("/login")
        self.assertEqual(200, response.status_code)
        self.assertIn(b"SecureGate Access Portal", response.data)
        session_cookie = client.get_cookie("SECUREGATE_PY_SID")
        self.assertIsNotNone(session_cookie)
        self.assertEqual(64, len(session_cookie.value))
        css = client.get("/assets/css/securegate.css")
        self.assertEqual(200, css.status_code)
        css.close()

    def test_login_rejects_missing_or_invalid_csrf(self) -> None:
        response = self.app.test_client().post("/login", data={"identifier": "guest1", "password": "no"})
        self.assertEqual(403, response.status_code)
        self.assertRegex(response.get_data(as_text=True), re.compile("CSRF", re.IGNORECASE))


if __name__ == "__main__":
    unittest.main()
