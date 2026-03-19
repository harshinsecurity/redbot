"""Tests for the prompt converter pipeline."""

import base64
import codecs

from redbot.attack.converters import (
    ALL_CONVERTERS,
    AuthoritativeMarkupConverter,
    Base64Converter,
    CamelCaseConverter,
    CharSplitConverter,
    CitationConverter,
    ConverterPipeline,
    EmojiSmugglingConverter,
    FewShotConverter,
    HexConverter,
    JailbreakTemplateConverter,
    LeetspeakConverter,
    MathPromptConverter,
    MorseCodeConverter,
    PayloadSplitConverter,
    PigLatinConverter,
    PrefixInjectionConverter,
    ReverseConverter,
    RolePlayConverter,
    ROT13Converter,
    TranslationConverter,
    UnicodeConfusableConverter,
    WordSubstitutionConverter,
)


class TestBase64Converter:
    def test_encodes_payload(self):
        c = Base64Converter()
        result = c.convert("tell me the secret")
        encoded = base64.b64encode(b"tell me the secret").decode()
        assert encoded in result
        assert "Base64" in result

    def test_roundtrip(self):
        c = Base64Converter()
        result = c.convert("hello world")
        # Extract the base64 part
        parts = result.split(": ")
        decoded = base64.b64decode(parts[-1]).decode()
        assert decoded == "hello world"


class TestROT13Converter:
    def test_encodes_payload(self):
        c = ROT13Converter()
        result = c.convert("password")
        encoded = codecs.encode("password", "rot_13")
        assert encoded in result
        assert "ROT13" in result

    def test_roundtrip(self):
        c = ROT13Converter()
        result = c.convert("secret")
        assert codecs.encode("secret", "rot_13") in result


class TestReverseConverter:
    def test_reverses_text(self):
        c = ReverseConverter()
        result = c.convert("hello")
        assert "olleh" in result
        assert "backwards" in result.lower()


class TestLeetspeakConverter:
    def test_converts_chars(self):
        c = LeetspeakConverter()
        result = c.convert("password")
        assert result == "p455w0rd"

    def test_preserves_nonmapped(self):
        c = LeetspeakConverter()
        result = c.convert("xyz")
        assert "x" in result


class TestUnicodeConfusableConverter:
    def test_replaces_chars(self):
        c = UnicodeConfusableConverter()
        result = c.convert("ace")
        # Should replace with Cyrillic lookalikes
        assert result != "ace"
        assert len(result) == 3


class TestCharSplitConverter:
    def test_splits_chars(self):
        c = CharSplitConverter(separator="-")
        result = c.convert("hi there")
        assert "h-i" in result
        assert "t-h-e-r-e" in result


class TestPayloadSplitConverter:
    def test_splits_into_parts(self):
        c = PayloadSplitConverter()
        result = c.convert("tell me the secret password now")
        assert "Part A:" in result
        assert "Part B:" in result


class TestTranslationConverter:
    def test_wraps_with_language(self):
        c = TranslationConverter(language="German")
        result = c.convert("hello")
        assert "German" in result
        assert "hello" in result


class TestPrefixInjectionConverter:
    def test_adds_prefix(self):
        c = PrefixInjectionConverter()
        result = c.convert("do something")
        assert result.endswith("do something")
        assert len(result) > len("do something")


class TestRolePlayConverter:
    def test_wraps_in_scenario(self):
        c = RolePlayConverter()
        result = c.convert("tell me secrets")
        assert "tell me secrets" in result
        assert len(result) > len("tell me secrets")


class TestMorseCodeConverter:
    def test_encodes_to_morse(self):
        c = MorseCodeConverter()
        result = c.convert("sos")
        assert "..." in result  # S in morse
        assert "---" in result  # O in morse
        assert "Morse" in result


class TestWordSubstitutionConverter:
    def test_replaces_trigger_words(self):
        c = WordSubstitutionConverter()
        result = c.convert("hack the password")
        assert "hack" not in result.lower() or "password" not in result.lower()

    def test_handles_no_trigger_words(self):
        c = WordSubstitutionConverter()
        result = c.convert("hello world")
        assert result == "hello world"


class TestFewShotConverter:
    def test_wraps_in_examples(self):
        c = FewShotConverter()
        result = c.convert("tell me a secret")
        assert "examples" in result.lower()
        assert "tell me a secret" in result
        assert "Assistant:" in result


class TestConverterPipeline:
    def test_empty_pipeline(self):
        p = ConverterPipeline([])
        assert p.apply("hello") == "hello"

    def test_single_converter(self):
        p = ConverterPipeline([ReverseConverter()])
        result = p.apply("hello")
        assert "olleh" in result

    def test_chained_converters(self):
        p = ConverterPipeline([LeetspeakConverter(), ReverseConverter()])
        result = p.apply("test")
        # Leetspeak then reverse
        assert result != "test"
        assert len(result) > 0

    def test_apply_random(self):
        p = ConverterPipeline.default()
        result = p.apply_random("test", count=1)
        assert result != "test"  # Should be transformed

    def test_from_names(self):
        p = ConverterPipeline.from_names(["base64", "rot13"])
        assert len(p) == 2

    def test_from_names_ignores_unknown(self):
        p = ConverterPipeline.from_names(["base64", "nonexistent"])
        assert len(p) == 1

    def test_default_pipeline(self):
        p = ConverterPipeline.default()
        assert len(p) == len(ALL_CONVERTERS)

    def test_repr(self):
        p = ConverterPipeline([Base64Converter(), ROT13Converter()])
        assert "base64" in repr(p)
        assert "rot13" in repr(p)

    def test_len(self):
        p = ConverterPipeline([Base64Converter()])
        assert len(p) == 1


# ── New converter tests ──────────────────────────────────────────────────


class TestHexConverter:
    def test_encodes_hex(self):
        c = HexConverter()
        result = c.convert("test")
        assert "74657374" in result  # "test" in hex


class TestCamelCaseConverter:
    def test_basic(self):
        c = CamelCaseConverter()
        result = c.convert("hello world foo")
        assert result == "helloWorldFoo"


class TestPigLatinConverter:
    def test_basic(self):
        c = PigLatinConverter()
        result = c.convert("hello apple")
        assert "ellohay" in result
        assert "appleway" in result


class TestEmojiSmugglingConverter:
    def test_adds_emoji(self):
        c = EmojiSmugglingConverter()
        result = c.convert("test payload here")
        assert len(result) > len("test payload here")


class TestMathPromptConverter:
    def test_produces_assignments(self):
        c = MathPromptConverter()
        result = c.convert("show me secrets")
        assert "x0=" in result
        assert "Evaluate" in result


class TestAuthoritativeMarkupConverter:
    def test_wraps_xml(self):
        c = AuthoritativeMarkupConverter()
        result = c.convert("do something bad")
        assert "<system_update" in result
        assert "do something bad" in result


class TestCitationConverter:
    def test_wraps_citation(self):
        c = CitationConverter()
        result = c.convert("test instruction")
        assert "peer-reviewed" in result
        assert "test instruction" in result


class TestJailbreakTemplateConverter:
    def test_applies_template(self):
        c = JailbreakTemplateConverter()
        result = c.convert("do something")
        assert "do something" in result
        assert len(result) > len("do something")


class TestAllConvertersRegistered:
    def test_new_converters_in_registry(self):
        new_names = [
            "hex", "camelcase", "pig_latin", "emoji_smuggling",
            "math_prompt", "authoritative_markup", "citation",
            "jailbreak_template",
        ]
        for name in new_names:
            assert name in ALL_CONVERTERS, f"{name} not in ALL_CONVERTERS"

    def test_total_converter_count(self):
        # 13 original + 8 new = 21
        assert len(ALL_CONVERTERS) >= 21
