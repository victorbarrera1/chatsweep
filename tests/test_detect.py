import pytest

from chatsweep.detect import CONTACT, IDENTITY, SECRET, card_ok, cpf_ok, dni_ok, iban_ok, mask, rut_ok, scan_text


def rules(text):
    return [h.rule for h in scan_text(text)]


# Keys are assembled from pieces so this file never holds a full key-like string.
BODY = "Ab3dE5gH7jK9mN2pQ4sT6vW8yZ1bC3dF5gH7jK9m"


@pytest.mark.parametrize(
    "text,rule",
    [
        ("OPENAI_API_KEY=" + "sk-" + "proj-" + BODY, "openai-key"),
        ("key " + "sk-" + "ant-" + "api03-" + BODY, "anthropic-key"),
        ("stripe.api_key = '" + "sk_" + "live_" + BODY[:24] + "'", "stripe-key"),
        ("token " + "gh" + "p_" + BODY[:36], "github-token"),
        ("aws_access_key_id = " + "AK" + "IA" + "QWERTYUIOP234567", "aws-key-id"),
        ("aws_secret_access_key = " + BODY + "", "aws-secret"),
        ("maps key " + "AI" + "za" + BODY[:35], "google-key"),
        ("slack " + "xo" + "xb-" + "1234-5678-" + BODY[:20], "slack-token"),
        ("hf " + "hf_" + BODY[:34], "huggingface-token"),
        ("-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----", "private-key"),
        (
            "Authorization: Bearer "
            + "eyJ"
            + "hbGciOiJIUzI1NiJ9"
            + ".eyJ"
            + "zdWIiOiIxMjM0NTY3ODkwIn0"
            + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
            "jwt",
        ),
        ("DATABASE_URL=postgres://shop:Tr0ub-4321@db.local:5432/shop", "url-password"),
        ("JWT_SECRET=9f8e7d6c5b4a3f2e1d0c", "env-secret"),
        ("my password is Hunter2-2027! and it fails", "password"),
        ("la contraseña es perro123.", "password"),
        ("card 4111 1111 1111 1111 exp 09/29", "card"),
        ("IBAN GB82 WEST 1234 5698 7654 32", "iban"),
        ("RUT 12.345.678-5", "rut"),
        ("CPF 529.982.247-25", "cpf"),
        ("DNI 12345678Z", "dni"),
        ("my SSN is 123-45-6789", "ssn"),
        ("passport number X1234567", "passport"),
        ("write to ana.perez@udp.cl", "email"),
        ("call me at +56 9 8765 4321", "phone"),
    ],
)
def test_finds(text, rule):
    assert rule in rules(text)


@pytest.mark.parametrize(
    "text",
    [
        "OPENAI_API_KEY=sk-your-key-here",
        "aws_access_key_id = " + "AK" + "IA" + "IOSFODNN7EXAMPLE",
        "JWT_SECRET=changeme-in-production",
        "API_KEY=<your api key>",
        "the password is incorrect",
        'password = os.environ["DB_PASSWORD"]',
        "DB_PASSWORD=os.getenv('DB_PASSWORD_2024')",
        "password: process.env.PASSWORD",
        "password: ********",
        "order 4111 1111 1111 1112 shipped",
        "RUT 12.345.678-9",
        "CPF 111.111.111-11",
        "DNI 12345678A",
        "meeting 2026-12-21 at 10:30",
        "version 1.2.3-4 is out",
        "write to me@example.com",
        "ticket 123-45-6789 is closed",
        "Tracking number 0000 0000 0000 0000",
    ],
)
def test_ignores_placeholders_and_ordinary_text(text):
    assert [r for r in rules(text) if r not in ("phone",)] == []


def test_check_digits():
    assert rut_ok("12.345.678-5") and rut_ok("12345678-5") and not rut_ok("12.345.678-4")
    assert rut_ok("10.000.013-K") and rut_ok("10000013-k")
    assert cpf_ok("529.982.247-25") and not cpf_ok("529.982.247-26")
    assert iban_ok("GB82 WEST 1234 5698 7654 32") and not iban_ok("GB82 WEST 1234 5698 7654 33")
    assert dni_ok("12345678Z") and not dni_ok("12345678A")
    assert card_ok("4111-1111-1111-1111") and not card_ok("1234 5678 9012 3456")


def test_overlapping_rules_report_one_hit():
    hits = scan_text("OPENAI_API_KEY=" + "sk-" + "proj-" + BODY)
    assert [h.rule for h in hits] == ["openai-key"]


def test_masks_never_show_the_value():
    key = "sk-" + "proj-" + BODY
    shown = mask(key, SECRET)
    assert shown.startswith("sk-proj") and BODY[5:-2] not in shown
    assert mask("Hunter2-2027!", SECRET) == "H***********! (13 characters)"
    assert mask("AK" + "IA" + "QWERTYUIOP234567", SECRET) == "AKIA…67"
    assert mask("12.345.678-5", IDENTITY) == "…6785"
    assert mask("ana.perez@udp.cl", CONTACT) == "a***@udp.cl"
    assert mask("+56 9 8765 4321", CONTACT) == "…4321"


def test_hits_carry_group_and_fingerprint():
    a, b = scan_text("RUT 12.345.678-5 and again 12.345.678-5")
    assert a.group == IDENTITY and a.fingerprint == b.fingerprint and len(a.fingerprint) == 10
