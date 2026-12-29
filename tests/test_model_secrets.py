"""Offline checks of user data at the managed model boundary."""

import json

import pytest
from runtime import assessment_host as host
from runtime.analyst_host import HostReply
from runtime.model_secrets import ModelSecretError, ModelSecrets
from runtime.multi_repo_scope import AssessmentScope, RepositoryView

RID = "repo-0123456789abcdef"
SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}


class RecordingHost:
    def __init__(self, *summaries):
        self.requests = []
        self.summaries = iter(summaries)

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        self.requests.append((system, prompt, schema))
        return HostReply({"action": "complete", "reads": [], "artifact": {"summary": next(self.summaries)}}, 0.01)


def exchange(tmp_path, transport, *, files=None, **changes):
    repo = RepositoryView(RID, tmp_path, "a" * 40, "b" * 64, files or {})
    options = dict(
        instructions="Review the supplied material.",
        context={},
        artifact_schema=SCHEMA,
        allowed_sources=frozenset((RID, path) for path in repo.files),
        timeout_s=30,
        should_stop=lambda: False,
    )
    return host.run_exchange(transport, AssessmentScope((repo,), tmp_path / "out"), **(options | changes))


def test_model_handoff_masks_source_repeats_and_corrections(tmp_path, monkeypatch):
    credential = "fixture1:with spaces & punctuation"
    configured = "offline-provider-example"
    token = "glpat-" + "x" * 22
    monkeypatch.setenv("OPENAI_API_KEY", configured)
    files = {"a.txt": credential.encode(), "z.py": f'password = "{credential}"'.encode()}
    transport = RecordingHost(f"draft {token}", "accepted")

    def review(artifact, slices):
        if artifact["summary"].startswith("draft"):
            raise ValueError("Please correct this draft.")

    result = exchange(
        tmp_path,
        transport,
        files=files,
        preload=[(RID, p, 1, 1) for p in files],
        context={"note": f"{credential} and {configured}"},
        review=review,
    )
    assert result.calls == len(transport.requests) == 2
    for system, prompt, schema in transport.requests:
        assert str(prompt) == "".join(prompt.blocks)
        message = json.dumps([system, prompt.blocks, schema])
        assert all(value not in message for value in (configured, token, credential, "with spaces & punctuation"))
        assert "[REDACTED]" in prompt
    assert "rejected_result" in transport.requests[1][1]


@pytest.mark.parametrize("location", ["instructions", "schema", "key"])
def test_uncheckable_contract_withholds_the_call_without_echoing_values(tmp_path, location):
    synthetic = "sk-proj-" + "s" * 30
    changes = {
        "instructions": {"instructions": synthetic},
        "schema": {"artifact_schema": dict(SCHEMA, description=synthetic)},
        "key": {"context": {synthetic: "hello"}},
    }
    transport = RecordingHost()
    with pytest.raises(ModelSecretError) as exc:
        exchange(tmp_path, transport, **changes[location])
    assert transport.requests == [] and synthetic not in str(exc.value)


def test_secret_limit_and_structured_escaped_values_fail_closed(monkeypatch):
    guard = ModelSecrets()
    secret = 'fixture "quoted" value'
    assert guard.protect({"note": secret, "nested": {"api_key": secret}}) == {
        "note": "[REDACTED]",
        "nested": {"api_key": "[REDACTED]"},
    }
    monkeypatch.setattr("runtime.model_secrets.MAX_VALUES", 1)
    with pytest.raises(ModelSecretError):
        guard.protect({"password": "another fixture"})
    with pytest.raises(ModelSecretError):
        guard.require_clean("another fixture")


def test_each_role_remembers_values_seen_by_an_earlier_role(tmp_path):
    synthetic = "offline-cross-role-example"
    scope = AssessmentScope((), tmp_path)
    first = RecordingHost("accepted")
    second = RecordingHost("accepted")
    options = dict(
        instructions="review",
        artifact_schema=SCHEMA,
        allowed_sources=frozenset(),
        timeout_s=10,
        should_stop=lambda: False,
    )
    host.run_exchange(first, scope, context={"settings": {"password": synthetic}}, **options)
    host.run_exchange(second, scope, context={"unlabelled": synthetic}, **options)
    assert all(synthetic not in transport.requests[0][1] for transport in (first, second))
    assert "[REDACTED]" in second.requests[0][1]


def test_bare_copy_of_a_pem_body_is_withheld_from_model_input():
    line = "MIIB" + "7" * 56
    private = "-----BEGIN PRIVATE KEY-----\n" + line + "\n-----END PRIVATE KEY-----"
    packet = ModelSecrets().protect({"source": private, "copy": line})
    assert line not in json.dumps(packet)


def test_authorization_headers_and_url_credentials_are_removed_with_their_repeats():
    opaque = "offline-header-example"
    guard = ModelSecrets()
    packet = guard.protect(
        {
            "headers": {"Authorization": f"Bearer {opaque}"},
            "note": opaque,
            "url": "https://reader:offline%23example@example.invalid/",
            "repeat": "offline#example",
        }
    )
    assert packet["note"] == packet["repeat"] == "[REDACTED]"
    assert "offline" not in json.dumps(packet)


def test_escaped_known_value_in_serialized_input_stops_before_transmission():
    with pytest.raises(ModelSecretError):
        ModelSecrets(["fixture123"]).protect(r'{"note":"fixture\u003123"}')


def test_unquoted_assignment_keeps_no_reusable_suffix():
    value = "fixture123:rest&more"
    packet = ModelSecrets().protect({"first": value, "config": "db_password=" + value})
    assert value not in json.dumps(packet) and "rest&more" not in json.dumps(packet)


@pytest.mark.parametrize("backend", ["codex", "copilot"])
def test_subscription_cli_receives_only_the_checked_prompt(tmp_path, monkeypatch, backend):
    from pathlib import Path

    from appsec_analyzer import codex_cli, copilot_cli

    synthetic = "offline-subscription-secret"
    monkeypatch.setenv("GH_TOKEN", synthetic)
    module, adapter = (
        (codex_cli, codex_cli.CodexCliTransport)
        if backend == "codex"
        else (copilot_cli, copilot_cli.CopilotCliTransport)
    )
    runtime = {"executable": "offline", "features": {}}
    transport = adapter(tmp_path, "fixture-model", "medium", runtime)
    sent = []

    def capture(argv, *, data, cwd, **kwargs):
        material = [data, json.dumps(argv).encode()]
        material.extend(p.read_bytes() for p in Path(cwd).iterdir() if p.is_file())
        sent.extend(material)
        raise StopIteration("captured before process launch")

    monkeypatch.setattr(module, "_run", capture)
    with pytest.raises(StopIteration, match="captured"):
        exchange(tmp_path, transport, context={"note": synthetic})
    assert b"[REDACTED]" in sent[0]
    assert all(synthetic.encode() not in item for item in sent)


def test_claude_cache_blocks_reach_the_cli_without_secrets(tmp_path, monkeypatch):
    from runtime.analyst_host import ClaudeCliTransport

    from tests.test_analyst_host import fake_host, log

    synthetic = "offline-claude-example"
    monkeypatch.setenv("ANTHROPIC_API_KEY", synthetic)
    reply = {
        "type": "result",
        "is_error": False,
        "total_cost_usd": 0.01,
        "structured_output": {"action": "complete", "reads": [], "artifact": {"summary": "checked"}},
    }
    executable = fake_host(tmp_path, f"print(json.dumps({reply!r}))\n")
    adapter = ClaudeCliTransport(tmp_path / "work", executable=executable, cache_blocks=True)
    exchange(tmp_path, adapter, context={"note": synthetic}, shared_context_keys=1)
    record = log(tmp_path)
    assert synthetic not in json.dumps(record)
    blocks = json.loads(record["prompt"])["message"]["content"]
    assert any("[REDACTED]" in block["text"] for block in blocks)


def test_camel_case_and_secret_key_credentials_never_reach_the_model(tmp_path):
    files = {
        "config.js": b'window.C = { adminApiKey: "fixture1-value-x7" };\nconst dbPassword = "fixture2-value-x7";\n',
        "settings.py": b'SECRET_KEY = "fixture3-value-x7"\n',
        "values.yaml": b"adminPassword: fixture4-value-x7\n",
        "app.json": b'{"clientSecret": "fixture5-value-x7"}\n',
        "auth.js": b"const verifyToken = promisify(jwt.verify)\n",
    }
    transport = RecordingHost("accepted")
    exchange(tmp_path, transport, files=files, preload=[(RID, path, 1, 2) for path in files])
    message = json.dumps([[system, prompt.blocks, schema] for system, prompt, schema in transport.requests])
    assert not any(f"fixture{n}-value-x7" in message for n in range(1, 6))
    # Code that only names a credential stays readable for the analysis.
    assert "promisify(jwt.verify)" in message


@pytest.mark.parametrize("mask", ["*", "***", "****", "********"])
def test_an_asterisk_mask_is_no_secret_and_does_not_collide_with_the_redaction_marker(mask):
    secrets = ModelSecrets()
    text = f'password = "{mask}"\nother = "kept"\n'
    assert secrets.text(text, source=True) == text
    secrets.learn(text)
    assert mask not in secrets.values
    assert secrets.protect([text]) == [text]


def test_a_real_secret_next_to_a_mask_is_still_redacted_without_failing():
    secrets = ModelSecrets()
    text = 'masked = "***"\npassword = "s3cr3t-Value-91"\n'
    secrets.learn(text)
    cleaned = secrets.text(text, source=True)
    assert "s3cr3t-Value-91" not in cleaned and 'masked = "***"' in cleaned


@pytest.mark.parametrize("word", ["object", "string", "complete", "schema", "source", "context", "path", "x"])
def test_a_short_repository_password_that_names_analyzer_vocabulary_does_not_withhold_the_call(tmp_path, word):
    # Instructions, schema, preamble and packet keys are Analyzer's own text.
    # A short password that happens to be one of their words discloses nothing there.
    files = {"config.py": f'password = "{word}"\nprint({word!r})\n'.encode()}
    transport = RecordingHost("accepted")
    exchange(
        tmp_path,
        transport,
        files=files,
        preload=[(RID, "config.py", 1, 2)],
        instructions=f"Review the supplied material; return a complete {word} result.",
        context={"note": f"the {word} value"},
    )
    assert len(transport.requests) == 1
    _, prompt, _ = transport.requests[0]
    # Every copy in the data is masked: the quoted literal and the word in the note.
    assert f"'{word}'" not in prompt and f"the {word} value" not in prompt
    assert "the [REDACTED] value" in prompt


def test_a_short_known_value_is_masked_as_a_word_but_not_inside_longer_words():
    guard = ModelSecrets()
    guard.learn('password = "admin"\n')
    assert guard.protect("login admin as administrator; admin_panel; /admin/") == (
        "login [REDACTED] as administrator; admin_panel; /[REDACTED]/"
    )


@pytest.mark.parametrize("blank", [" ", "  ", "\t"])
def test_a_blank_password_is_no_secret_and_leaves_ordinary_text_alone(blank):
    # A test that posts a blank password teaches no secret. Learned as one, the blank would
    # replace every space of every model input and push packets past their limit.
    guard = ModelSecrets()
    guard.learn("password: 'pwned'\n")
    guard.learn(f"      .send({{\n        password: '{blank}'\n      }})\n")
    guard.learn({"password": blank})
    text = "if (ok)  return this.http.get(url)\tdone"
    assert guard.protect(text) == text
    guard.require_clean(text)
    # The source line with the blank password goes to the model unchanged.
    source = f"        password: '{blank}'\n"
    assert guard.protect(source) == source
    # A real password beside the blank one is still masked.
    assert guard.protect("login pwned now") == "login [REDACTED] now"


def test_a_quote_left_open_on_a_source_line_is_not_read_across_the_next_lines():
    # Each source line is its own data string, checked on its own. Joined in the prompt, the quote
    # left open after access_token= would reach a quote lines later; only Analyzer's own text is
    # searched for detections as a whole.
    from runtime.assessment_host import _prompt

    guard = ModelSecrets()
    guard.learn('password = "pwned"\n')
    lines = [
        "1:   return this.http.get('https://example.test/userinfo?access_token=' + accessToken)",
        "2: }",
        "3: saveLoginIp () {",
        "4:   return this.http.post('/rest/saveLoginIp')",
    ]
    prompt = _prompt({"context": {"note": "plain"}, "source_slices": [{"lines": lines}]}, secrets=guard)
    guard.check_request("instructions", prompt, {"type": "object"})


def test_long_learned_values_and_credentials_still_withhold_analyzer_text(tmp_path, monkeypatch):
    long_value = "fixture-long-value-0123456789"
    guard = ModelSecrets()
    guard.learn(f'password = "{long_value}"\n')
    with pytest.raises(ModelSecretError):
        guard.check_request(f"Never mention {long_value}.", "data", {})
    short_credential = "ab12"
    monkeypatch.setenv("OPENAI_API_KEY", short_credential)
    configured = ModelSecrets.configured()
    with pytest.raises(ModelSecretError):
        configured.check_request("system", "data", {"description": f"xx{short_credential}yy"})
    # A credential merged into a shared set keeps matching anywhere.
    shared = ModelSecrets()
    shared.merge(configured)
    assert short_credential in shared.credentials
    with pytest.raises(ModelSecretError):
        shared.check_request(f"zz{short_credential}zz", "data", {})


def test_a_short_value_copied_into_framed_data_is_still_withheld():
    from runtime.assessment_host import _prompt

    guard = ModelSecrets()
    guard.learn('password = "object"\n')
    prompt = _prompt({"context": {"note": "plain"}, "source_slices": []}, secrets=guard)
    guard.check_request("instructions", prompt, {"type": "object"})
    # The same text with the value added to the data part no longer matches its framing.
    forged = type(prompt)([block.replace("plain", "object") for block in prompt.blocks])
    forged.framing = prompt.framing
    with pytest.raises(ModelSecretError):
        guard.check_request("instructions", forged, {"type": "object"})
    # A prompt without a framing record counts entirely as data.
    with pytest.raises(ModelSecretError):
        guard.check_request("instructions", str(forged), {"type": "object"})


def test_a_key_holding_a_detected_or_long_secret_still_withholds_the_call():
    guard = ModelSecrets()
    with pytest.raises(ModelSecretError):
        guard.protect({'password = "fixture-1"': "value"})
    guard = ModelSecrets()
    guard.learn('password = "fixture-long-value-0123456789"\n')
    with pytest.raises(ModelSecretError):
        guard.protect({"fixture-long-value-0123456789": 1})
    # A short learned word as a structural key is no copy of the secret.
    guard = ModelSecrets()
    guard.learn('password = "context"\n')
    assert guard.protect({"context": "a context b"}) == {"context": "a [REDACTED] b"}


def test_a_known_value_inside_a_redaction_marker_is_left_alone():
    guard = ModelSecrets()
    text = 'password = "chars"\nother = "chars"\n'
    guard.learn(text)
    masked = guard.text(text, source=True)
    assert masked == 'password = "**** (5 chars)"\nother = "**** (5 chars)"\n'
    guard.require_clean(masked)


def test_a_value_that_begins_with_a_redaction_marker_is_masked_whole():
    # Source that quotes the marker itself, followed by more text, such as a
    # test of the masking, once stopped every scan of the repository.
    from runtime.multi_repo_scope import _masked_source

    value = "[PEM PRIVATE KEY — REDACTED]\\\\r\\\\n{KEY_LINE}"
    text = f"privateKey = '{value}'\nkept = '[PEM PRIVATE KEY — REDACTED]'\n"
    masked = _masked_source(text)
    assert masked == f"privateKey = '**** ({len(value)} chars)'\nkept = '[PEM PRIVATE KEY — REDACTED]'\n"
    assert len(masked.splitlines()) == len(text.splitlines())

    secrets = ModelSecrets()
    secrets.learn(text)
    cleaned = secrets.protect([text])[0]
    assert value not in cleaned and "{KEY_LINE}" not in cleaned
    # A plain marker elsewhere still stands for a removed value and is left alone.
    assert cleaned.endswith("kept = '[PEM PRIVATE KEY — REDACTED]'\n")
    secrets.require_clean(cleaned)


def test_a_source_without_a_secret_is_returned_as_it_is_without_a_second_scan(monkeypatch):
    from runtime.multi_repo_scope import _masked_source

    checked = []
    monkeypatch.setattr(ModelSecrets, "require_clean", lambda self, data: checked.append(data))
    text = 'print("hi")\n'
    assert _masked_source(text) == text
    assert checked == []


def test_a_source_with_a_secret_is_masked_and_checked_again(monkeypatch):
    from runtime.multi_repo_scope import _masked_source

    checked = []
    original = ModelSecrets.require_clean

    def record(self, data):
        checked.append(data)
        return original(self, data)

    monkeypatch.setattr(ModelSecrets, "require_clean", record)
    masked = _masked_source('password = "fixture-value-0123"\n')
    assert masked == 'password = "**** (18 chars)"\n'
    assert checked == [masked]


def test_a_masked_source_whose_check_fails_is_withheld(monkeypatch):
    from runtime.multi_repo_scope import _masked_source

    def refuse(self, data):
        raise ModelSecretError()

    monkeypatch.setattr(ModelSecrets, "require_clean", refuse)
    with pytest.raises(ModelSecretError):
        _masked_source('password = "fixture-value-0123"\n')


def test_a_documented_placeholder_after_a_known_prefix_does_not_withhold_the_source():
    from runtime.multi_repo_scope import _masked_source

    # The header teaches the prefix "umami_" as a value; the quoted placeholder holds it with a rest.
    text = 'Authorization: Bearer umami_<your-api-key>\n"UMAMI_API_TOKEN": "umami_…"\n'
    masked = _masked_source(text)
    assert masked == 'Authorization: Bearer **** (6 chars)<your-api-key>\n"UMAMI_API_TOKEN": "****"\n'
    assert _masked_source(masked) == masked


def test_the_rest_of_a_value_beside_a_known_prefix_is_masked_with_it():
    secrets = ModelSecrets()
    text = 'Authorization: Bearer umami_<k>\n"token": "umami_Fixture0Rest9xyz"\n'
    masked = secrets.protect(text)
    assert "Fixture0Rest9xyz" not in masked and '"token": "[REDACTED]"' in masked
    secrets.require_clean(masked)


def test_a_known_value_used_as_a_property_name_does_not_withhold_the_source():
    from runtime.multi_repo_scope import _masked_source

    # Strapi's auth test: a fixture password that is also a property name. Masking it
    # left "internals.**** (11 chars)", whose rest "internals" a detector then flagged.
    text = (
        "const internals = {\n"
        "  newPassword: 'Fixture12345',\n"
        "};\n"
        "send({ password: 'newPassword', passwordConfirmation: 'newPassword' });\n"
        "send({ password: internals.newPassword, currentPassword: internals.newPassword });\n"
    )
    masked = _masked_source(text)
    assert "Fixture12345" not in masked and "newPassword" not in masked
    assert "password: ****," in masked
    assert _masked_source(masked) == masked


@pytest.mark.parametrize(
    "text",
    [
        'Authorization: Bearer umami_<your-api-key>\n"UMAMI_API_TOKEN": "umami_…"\n',
        'Authorization: Bearer abc\n"token": "abc-x"\n',
        'Authorization: Bearer key_<token>\napi_key = "key_..."\n',
        'url = "https://user:changeme@db.example/app"\npassword = "changeme"\n',
        'password = "${DB_PASSWORD}"\ntoken = "xxx"\nsecret = "***"\n',
        "newPassword: 'Fixture12345'\npassword: internals.newPassword,\n",
    ],
)
def test_masking_twice_changes_nothing(text):
    secrets = ModelSecrets()
    once = secrets.protect(text)
    assert secrets.protect(once) == once
    secrets.require_clean(once)
    fresh = ModelSecrets()
    assert fresh.protect(once) == once


def test_a_quote_matches_the_line_as_stored_or_as_the_prompt_masked_it():
    from runtime.model_secrets import quoted_from

    line = "fetch(`/v1/Zq9xLm4Tp7Rv2Wn8/records`)"
    secrets = ModelSecrets(["Zq9xLm4Tp7Rv2Wn8"])
    shown = secrets.text(line)
    assert shown != line
    assert quoted_from(line, line, None)
    assert quoted_from(shown, line, secrets)
    assert quoted_from("/v1/" + shown.split("/v1/")[1][:10], line, secrets)
    assert not quoted_from(shown, line, None)
    # A marker counts only where masking put it.
    assert not quoted_from(line.replace("records", "[REDACTED]"), line, secrets)


def test_analyzer_words_and_repository_names_are_never_learned_from_source():
    """2026-12-07 strapi: `auth = component '…'` taught `component`, and every component ID became
    `[REDACTED]-<hash>`; the model could name no component."""
    secrets = ModelSecrets(["provider-token-component"])
    secrets.learn("auth = component 'Authentication and authorization' {\npassword = stratosphere1\n")
    assert "component" not in secrets.values and "stratosphere1" in secrets.values
    assert secrets.text("component-b49b2d104bcc350a to external") == "component-b49b2d104bcc350a to external"
    # The prompt check does not refuse a source line whose detected value is such a word.
    line = {"line": "auth = component 'Authentication and authorization' {"}
    assert secrets.protect(line) == line
    secrets.learn("token = strapiprojectname\n")
    secrets.make_public(["strapiprojectname"])
    assert "strapiprojectname" not in secrets.values
    assert secrets.text("label strapiprojectname") == "label strapiprojectname"
    # A credential given at construction stays masked, whatever it contains.
    assert "provider-token-component" in secrets.credentials
    merged = ModelSecrets()
    merged.merge(secrets)
    assert "strapiprojectname" in merged.public and "strapiprojectname" not in merged.values


def test_a_value_another_job_learns_while_a_request_is_built_does_not_withhold_it(tmp_path):
    """2026-12-27 juice-shop: parallel jobs share the known values. One learned after a prompt was
    rendered and before it was checked stood unmasked in the prompt, and the whole run stopped."""
    import threading

    files = {"a.ts": b"const role = customer\n"}
    repo = RepositoryView(RID, tmp_path, "a" * 40, "b" * 64, files)
    scope = AssessmentScope((repo,), tmp_path / "out")
    learners = []

    def constrain(schema, slices, fits):
        # The prompt is rendered and not checked yet when the other job's answer arrives.
        learner = threading.Thread(target=scope.model_secrets.learn, args=("password: 'customer'",))
        learner.start()
        learner.join(0.3)
        learners.append(learner)
        return schema

    def run(transport):
        return host.run_exchange(
            transport,
            scope,
            instructions="Review the supplied material.",
            context={},
            artifact_schema=SCHEMA,
            allowed_sources=frozenset({(RID, "a.ts")}),
            timeout_s=30,
            should_stop=lambda: False,
            preload=[(RID, "a.ts", 1, 1)],
            constrain_response=constrain,
        )

    first = RecordingHost("accepted")
    assert run(first).artifact == {"summary": "accepted"}
    learners[0].join(5)
    assert "customer" in scope.model_secrets.values
    # Every request built from then on masks the value.
    second = RecordingHost("accepted")
    run(second)
    assert "customer" not in second.requests[0][1] and "[REDACTED]" in second.requests[0][1]


def test_a_value_learned_while_the_schema_is_built_is_masked_in_the_prompt_that_is_sent(tmp_path):
    def constrain(schema, slices, fits):
        fits(schema, ["password: 'customer'"])
        return schema

    transport = RecordingHost("accepted")
    exchange(
        tmp_path,
        transport,
        files={"a.ts": b"const role = customer\n"},
        preload=[(RID, "a.ts", 1, 1)],
        constrain_response=constrain,
    )
    ((_, prompt, _),) = transport.requests
    assert "customer" not in prompt and "[REDACTED]" in prompt


def test_a_request_that_masking_cannot_make_safe_is_still_withheld():
    from runtime.assessment_host import _prompt

    long_value = "fixture-long-value-0123456789"
    guard = ModelSecrets()
    guard.learn(f'password = "{long_value}"\n')
    built = []

    def build():
        built.append(1)
        return f"Never mention {long_value}.", _prompt({"context": {"note": "plain"}}, secrets=guard), {}

    with pytest.raises(ModelSecretError):
        guard.request(build)
    assert len(built) == 1


@pytest.mark.parametrize(
    "value, text",
    [("none", "first\none second"), ("test", "\test"), ("refresh", "a\refresh"), ("new", "is\new")],
)
def test_a_json_escape_before_a_word_is_no_copy_of_a_known_value(value, text):
    # JSON writes a line break as a backslash and "n", so "one" on a new line reads "none" there.
    from runtime.assessment_host import _prompt

    guard = ModelSecrets()
    guard.learn(f"password = '{value}'\n")
    prompt = _prompt({"context": {"note": text}, "source_slices": []}, secrets=guard)
    assert json.loads(prompt.split("DATA\n", 1)[1].rsplit("\n", 2)[0])["context"]["note"] == text
    guard.check_request("instructions", prompt, {"type": "object"})
    # A real copy on its own line, added to the prompt after masking, is still found.
    forged = type(prompt)([block.replace(json.dumps(text)[1:-1], f"x\\n{value}") for block in prompt.blocks])
    forged.framing = prompt.framing
    with pytest.raises(ModelSecretError):
        guard.check_request("instructions", forged, {"type": "object"})


@pytest.mark.parametrize(
    "literal, value",
    [('"abcd\\"efgh12"', 'abcd"efgh12'), ("'ab\\\\cd1234'", "ab\\cd1234"), ("'it\\'s1234'", "it's1234")],
)
def test_the_value_an_escaped_literal_stands_for_is_masked_too(literal, value):
    from runtime.assessment_host import _prompt

    guard = ModelSecrets()
    guard.learn(f"password = {literal}\n")
    prompt = _prompt({"context": {"note": f"login {value} now"}, "source_slices": []}, secrets=guard)
    assert "login [REDACTED] now" in prompt
    guard.check_request("instructions", prompt, {"type": "object"})


@pytest.mark.parametrize("literal", ["'\\t'", "'\\n'", "'\\\"'"])
def test_a_password_of_only_an_escape_does_not_withhold_ordinary_text(literal):
    from runtime.assessment_host import _prompt

    guard = ModelSecrets()
    guard.learn(f"password = {literal}\n")
    prompt = _prompt({"context": {"note": 'a\t"b"\nc'}, "source_slices": []}, secrets=guard)
    guard.check_request("instructions", prompt, {"type": "object"})
    assert "[REDACTED]" not in prompt


@pytest.mark.parametrize(
    "form",
    [
        'const password: string = "{}"',
        'passphrase: "{}"',
        "define('DB_PASSWORD', '{}');",
        "'password' => '{}',",
        'password := "{}"',
        "- name: DB_PASSWORD\n  value: {}",
        '<add key="DbPassword" value="{}"/>',
    ],
)
@pytest.mark.parametrize("value", ["Zq7vR2mKx9Lw4T", "a1b2c3"])
def test_a_credential_literal_of_any_language_never_reaches_the_model(form, value):
    source = form.format(value) + "\nconnect(user)"
    clean = ModelSecrets().protect({"source": source})["source"]
    assert value not in clean and clean.endswith("connect(user)")


@pytest.mark.parametrize(
    "text",
    [
        "'password' => 'required', 'email' => 'required|email'",
        "- name: ENABLE_TOKEN\n  value: true\n  required: true",
        '<property name="password" value="${db.password}"/>',
    ],
)
def test_a_rule_a_switch_or_a_reference_is_not_learned_as_a_credential(text):
    assert ModelSecrets().protect({"source": text}) == {"source": text}
