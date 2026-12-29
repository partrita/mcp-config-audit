from mcp_config_audit.masking import (
    find_secret_tokens,
    is_env_reference,
    is_placeholder,
    is_reference_value,
    mask_secret,
    mask_text,
    mask_value,
)


def test_mask_secret_keeps_family_prefix_and_last_four():
    assert mask_secret("sk-example-NOT-REAL-0000") == "sk-***0000"
    assert mask_secret("ghp_EXAMPLE_KEY_PLACEHOLDER_0000") == "ghp_***0000"
    assert mask_secret("xoxb-1111-2222-3333-abcd") == "xoxb-***abcd"
    assert mask_secret("plainsecretvalue9876") == "***9876"


def test_mask_secret_short_values():
    assert mask_secret("abc") == "***"
    assert mask_secret("") == ""
    assert mask_secret("sk-1234") == "sk-***"


def test_mask_secret_never_contains_middle():
    value = "sk-ant-zz-zz-zz-zz-zz-zz-zz-zz-0001"
    masked = mask_secret(value)
    assert masked == "sk-ant-***0001"
    assert "zz-zz-zz-zz" not in masked


def test_mask_value_handles_bearer():
    assert mask_value("Bearer EXAMPLE_TOKEN_PLACEHOLDER") == "Bearer ***LDER"
    assert mask_value("Bearer ${GITHUB_TOKEN}") == "Bearer ${GITHUB_TOKEN}"
    assert mask_value("Basic dXNlcjpwYXNz") == "Basic ***YXNz"


def test_mask_text_masks_embedded_tokens():
    fake_openai = "sk-zz-zz-zz-zz-zz-zz-zz-zz"
    fake_github = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    text = f"token leaked: {fake_openai} and {fake_github}"
    masked = mask_text(text)
    assert fake_openai not in masked
    assert fake_github not in masked
    assert "A1b2C3d4E5f6G7h8" not in masked
    assert masked.startswith("token leaked: sk-***")
    assert masked.endswith("ghp_***M3n4")


def test_find_secret_tokens_labels():
    found = find_secret_tokens("Authorization: Bearer abcdefgh12345678")
    assert found and found[0][0] == "Bearer token"


def test_placeholder_and_reference_detection():
    assert is_placeholder("sk-example-NOT-REAL-0000")
    assert is_placeholder("YOUR_API_KEY_HERE")
    assert not is_placeholder("sk-zz-zz-zz-zz-zz-zz-zz-zz")
    assert is_env_reference("${OPENAI_API_KEY}")
    assert is_env_reference("$OPENAI_API_KEY")
    assert is_env_reference("env:GITHUB_TOKEN")
    assert is_env_reference("<API_KEY>")
    assert not is_env_reference("sk-example-NOT-REAL-0000")
    assert is_reference_value("Bearer ${TOKEN}")
    assert not is_reference_value("Bearer EXAMPLE_TOKEN")
