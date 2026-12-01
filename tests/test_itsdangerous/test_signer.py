import base64
import hashlib
import types
from functools import partial

import pytest

from itsdangerous.encoding import base64_encode
from itsdangerous.exc import BadSignature
from itsdangerous.signer import HMACAlgorithm
from itsdangerous.signer import NoneAlgorithm
from itsdangerous.signer import Signer
from itsdangerous.signer import SigningAlgorithm
from itsdangerous.timed import TimestampSigner

# Long and distinctive, so finding one in a repr can't be a coincidence.
SECRET_KEYS = [
    pytest.param("text-secret-key-4f1d9a", id="str"),
    pytest.param(b"bytes-secret-key-8a2c7e", id="bytes"),
    pytest.param(
        [
            b"rotated-key-oldest-7d1e",
            b"rotated-key-middle-2b9f",
            b"rotated-key-newest-c3a0",
        ],
        id="rotated",
    ),
    pytest.param(
        [b"\x00\xffbinary-rotated-key-\x8f\x01", "text-rotated-key-\N{SNOWMAN}-05e1"],
        id="rotated-binary",
    ),
]


def key_material_forms(material):
    """Ways each key could appear in text: decoded, inside a bytes repr, or
    encoded as hex or base64.
    """
    for key in material:
        yield repr(key)[2:-1]
        yield key.hex()
        yield base64.b64encode(key).decode()
        yield base64_encode(key).decode()

        try:
            yield key.decode()
        except UnicodeDecodeError:
            pass


def assert_no_key_material(obj, material):
    for text in (repr(obj), str(obj)):
        for form in key_material_forms(material):
            assert form not in text


class _ReverseAlgorithm(SigningAlgorithm):
    def get_signature(self, key, value):
        return (key + value)[::-1]


class TestSigner:
    @pytest.fixture()
    def signer_factory(self):
        return partial(Signer, secret_key="secret-key")

    @pytest.fixture()
    def signer(self, signer_factory):
        return signer_factory()

    def test_signer(self, signer):
        signed = signer.sign("my string")
        assert isinstance(signed, bytes)
        assert signer.validate(signed)
        out = signer.unsign(signed)
        assert out == b"my string"

    def test_no_separator(self, signer):
        signed = signer.sign("my string")
        signed = signed.replace(signer.sep, b"*", 1)
        assert not signer.validate(signed)

        with pytest.raises(BadSignature):
            signer.unsign(signed)

    def test_broken_signature(self, signer):
        signed = signer.sign("b")
        bad_signed = signed[:-1]
        bad_sig = bad_signed.rsplit(b".", 1)[1]
        assert not signer.verify_signature(b"b", bad_sig)

        with pytest.raises(BadSignature) as exc_info:
            signer.unsign(bad_signed)

        assert exc_info.value.payload == b"b"

    def test_changed_value(self, signer):
        signed = signer.sign("my string")
        signed = signed.replace(b"my", b"other", 1)
        assert not signer.validate(signed)

        with pytest.raises(BadSignature):
            signer.unsign(signed)

    def test_invalid_separator(self, signer_factory):
        with pytest.raises(ValueError) as exc_info:
            signer_factory(sep="-")

        assert "separator cannot be used" in str(exc_info.value)

    @pytest.mark.parametrize(
        "key_derivation", ("concat", "django-concat", "hmac", "none")
    )
    def test_key_derivation(self, signer_factory, key_derivation):
        signer = signer_factory(key_derivation=key_derivation)
        assert signer.unsign(signer.sign("value")) == b"value"

    def test_invalid_key_derivation(self, signer_factory):
        signer = signer_factory(key_derivation="invalid")

        with pytest.raises(TypeError):
            signer.derive_key()

    def test_digest_method(self, signer_factory):
        signer = signer_factory(digest_method=hashlib.md5)
        assert signer.unsign(signer.sign("value")) == b"value"

    @pytest.mark.parametrize(
        "algorithm", (None, NoneAlgorithm(), HMACAlgorithm(), _ReverseAlgorithm())
    )
    def test_algorithm(self, signer_factory, algorithm):
        signer = signer_factory(algorithm=algorithm)
        assert signer.unsign(signer.sign("value")) == b"value"

        if algorithm is None:
            assert signer.algorithm.digest_method == signer.digest_method

    def test_secret_keys(self):
        signer = Signer("a")
        signed = signer.sign("my string")
        assert isinstance(signed, bytes)

        signer = Signer(["a", "b"])
        assert signer.validate(signed)
        out = signer.unsign(signed)
        assert out == b"my string"

    @pytest.mark.parametrize(
        ("digest_method", "name"),
        [
            pytest.param(hashlib.sha256, "sha256", id="hashlib"),
            pytest.param(partial(hashlib.new, "sha3_256"), "sha3_256", id="partial"),
            pytest.param("sha512", "sha512", id="str"),
            pytest.param(types.ModuleType("pep247_hash"), "pep247_hash", id="module"),
        ],
    )
    def test_repr_config(self, signer_factory, digest_method, name):
        signer = signer_factory(
            salt="my-salt", key_derivation="hmac", digest_method=digest_method
        )
        cls_name = type(signer).__name__
        assert repr(signer) == (
            f"<{cls_name} salt=b'my-salt' key_derivation='hmac' digest_method={name}>"
        )

    @pytest.mark.parametrize("secret_key", SECRET_KEYS)
    def test_repr_hides_secret_keys(self, signer_factory, secret_key):
        signer = signer_factory(secret_key=secret_key, salt="my-salt")
        keys = signer.secret_keys
        assert_no_key_material(signer, [*keys, *map(signer.derive_key, keys)])


@pytest.mark.parametrize(
    ("cls", "expect"),
    [
        (
            Signer,
            "<Signer salt=b'itsdangerous.Signer' key_derivation='django-concat'"
            " digest_method=sha1>",
        ),
        (
            TimestampSigner,
            "<TimestampSigner salt=b'itsdangerous.Signer'"
            " key_derivation='django-concat' digest_method=sha1>",
        ),
    ],
)
def test_repr_defaults(cls, expect):
    assert repr(cls("secret-key")) == expect


def test_abstract_algorithm():
    alg = SigningAlgorithm()

    with pytest.raises(NotImplementedError):
        alg.get_signature(b"a", b"b")
