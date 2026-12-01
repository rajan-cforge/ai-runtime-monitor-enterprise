"""The reader interface (design note section 3) and the generic masking pass."""

from __future__ import annotations

import dataclasses

import pytest

from claude_monitoring.agents import findings, masking
from claude_monitoring.agents.findings import Finding
from claude_monitoring.agents.model import Tri
from tests.agents.readers.conftest import make_agent


def _f(**kw):
    base = {
        "reader": "r",
        "category": "permission",
        "key": "k",
        "scope": "user",
        "state": Tri.YES,
        "reason": None,
        "label": "l",
        "location": None,
        "source": "s",
    }
    base.update(kw)
    return Finding(**base)


class TestFinding:
    def test_unknown_requires_a_reason_and_known_rejects_one(self):
        with pytest.raises(ValueError, match="reason"):
            _f(state=Tri.UNKNOWN)
        with pytest.raises(ValueError, match="reason"):
            _f(state=Tri.YES, reason="x")
        assert _f(state=Tri.UNKNOWN, reason="why").reason == "why"

    @pytest.mark.parametrize("scope", ["user", "managed", "project:/p/x", "process:41", "session:abc-1"])
    def test_valid_scopes(self, scope):
        assert _f(scope=scope).scope == scope

    @pytest.mark.parametrize("scope", ["", "global", "project:", "process:abc", "session:", "User"])
    def test_invalid_scopes_are_rejected(self, scope):
        with pytest.raises(ValueError, match="scope"):
            _f(scope=scope)

    def test_category_is_a_closed_set(self):
        with pytest.raises(ValueError, match="category"):
            _f(category="misc")

    def test_has_no_free_form_field(self):
        names = {f.name for f in dataclasses.fields(Finding)}
        assert names == {
            "reader", "category", "key", "scope", "state", "reason", "label", "location", "source", "heuristic", "basis"
        }  # fmt: skip

    def test_to_dict_is_flat_and_json_ready(self):
        d = _f(state=Tri.UNKNOWN, reason="why").to_dict()
        assert d["state"] == "unknown" and d["heuristic"] is False and set(d) >= {"reader", "scope", "basis"}


class _Good:
    name = "good"

    def applies_to(self, agent):
        return True

    def read(self, agent, ctx):
        return [_f(reader="good")]


class _Boom(_Good):
    name = "boom"

    def read(self, agent, ctx):
        raise RuntimeError("PLANTED-exception-secret /Users/x/.aws/credentials")


class _Skip(_Good):
    name = "skip"

    def applies_to(self, agent):
        return False


class _BadReturn(_Good):
    name = "badreturn"

    def read(self, agent, ctx):
        return ["not a finding"]


class TestRunner:
    def test_reader_exception_becomes_one_unknown_finding_without_exception_text(self, ctx):
        out = findings.run_readers(make_agent(), ctx, readers=[_Good(), _Boom()])
        boom = [f for f in out if f.reader == "boom"]
        assert len(boom) == 1 and boom[0].state is Tri.UNKNOWN
        assert boom[0].reason == "reader_error: RuntimeError"
        assert "PLANTED" not in repr(out)
        assert [f.reader for f in out if f.reader == "good"] == ["good"]

    def test_disabled_reader_reads_unknown_never_blank(self, ctx):
        ctx2 = dataclasses.replace(ctx, disabled=frozenset({"good"}))
        out = findings.run_readers(make_agent(), ctx2, readers=[_Good()])
        assert [(f.reader, f.state, f.reason) for f in out] == [("good", Tri.UNKNOWN, "reader_disabled")]

    def test_reader_that_does_not_apply_emits_nothing(self, ctx):
        assert findings.run_readers(make_agent(), ctx, readers=[_Skip()]) == []

    def test_reader_returning_non_findings_is_an_error_not_a_crash(self, ctx):
        out = findings.run_readers(make_agent(), ctx, readers=[_BadReturn()])
        assert out[0].state is Tri.UNKNOWN and out[0].reason.startswith("reader_error")

    def test_adding_a_reader_is_adding_one_file(self):
        names = {r.name for r in findings.load_readers()}
        assert {"claude_code_settings", "credentials_in_reach", "macos_grants"} <= names


AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYPLANTEDKY+"
assert len(AWS_SECRET) == 40


class TestMasking:
    MARK = masking.MARK

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("curl --password hunter2-PLANTED-1 https://x", "hunter2-PLANTED-1"),
            ("tool --token=PLANTED-tok-2 run", "PLANTED-tok-2"),
            ("tool --api-key PLANTED-key-3", "PLANTED-key-3"),
            ("tool --client-secret=PLANTED-4", "PLANTED-4"),
            ('curl -H "Authorization: Bearer PLANTED-bearer-5" https://x', "PLANTED-bearer-5"),
            ("curl -H 'Authorization: Basic UExBTlRFRC02' https://x", "UExBTlRFRC02"),
            ("GITHUB_TOKEN=PLANTED-env-7 gh api /user", "PLANTED-env-7"),
            ("export AWS_SECRET_ACCESS_KEY='PLANTED env 8'", "PLANTED env 8"),
            ('DB_PASSWORD="PLANTED-9" ./run', "PLANTED-9"),
            ("echo ghp_PLANTED0000000000000000000000000000000010", "ghp_PLANTED0000000000000000000000000000000010"),
            (
                "use sk-ant-PLANTED00000000000000000000000000000011 now",
                "sk-ant-PLANTED00000000000000000000000000000011",
            ),
            ("key AKIAPLANTED000000012 here", "AKIAPLANTED000000012"),
            ("xoxb-PLANTED-13-slack", "xoxb-PLANTED-13-slack"),
            ("https://user:PLANTEDpw14@host/path", "PLANTEDpw14"),
            ("https://host/p?api_key=PLANTED15&x=1", "PLANTED15"),
            ("deploy 0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"),
            # --- ruling 2026-12-01: forms that passed the first version ---
            (f"aws configure set aws_secret_access_key {AWS_SECRET}", AWS_SECRET),
            (f"aws configure set aws_secret_access_key {AWS_SECRET} --profile x", AWS_SECRET),
            (f"export K=AKIAPLANTED000000012; echo {AWS_SECRET}", AWS_SECRET),
            (f"creds AKIAPLANTED000000012 {AWS_SECRET}", AWS_SECRET),
            (f"echo {AWS_SECRET}", AWS_SECRET),
            ("cat > c.yml <<EOF\npassword: PLANTED-yaml-20\nEOF", "PLANTED-yaml-20"),
            ("db:\n  password:   'PLANTED yaml 21'", "PLANTED yaml 21"),
            ('echo \'{"token": "PLANTED-json-22"}\' > c.json', "PLANTED-json-22"),
            ('{"api_key":"PLANTED-json-23","x":1}', "PLANTED-json-23"),
            ("{'client_secret': 'PLANTED-py-24'}", "PLANTED-py-24"),
            ("mysql -pPLANTED25 -u root db", "PLANTED25"),
            ("mysqldump -uroot -pPLANTED26 db > out.sql", "PLANTED26"),
            ("curl -u user:PLANTED27 https://x", "PLANTED27"),
            ("curl --user 'admin:PLANTED 28' https://x", "PLANTED 28"),
            ("curl --proxy-user p:PLANTED29 https://x", "PLANTED29"),
            ("vault write secret/x password PLANTED30", "PLANTED30"),
            ("tool set api_key PLANTED31", "PLANTED31"),
            ("gh auth login --with-token PLANTED32", "PLANTED32"),
            ("heroku config:set SECRET_KEY_BASE PLANTED33", "PLANTED33"),
            ("sshpass -p PLANTED34 ssh host", "PLANTED34"),
            # --- commas and braces inside an unquoted value must not end the mask ---
            ("tool --password=ab,PLANTED35}cd run", "PLANTED35"),
            ("tool --token ab,PLANTED36,cd", "PLANTED36"),
            ("DB_PASSWORD=x,PLANTED37}y ./run", "PLANTED37"),
            ("password: a,PLANTED38", "PLANTED38"),
            ("{token: abc}PLANTED39, x: 1}", "PLANTED39"),
            ("set api_key ab,PLANTED40", "PLANTED40"),
        ],
    )
    def test_secret_like_values_are_masked(self, text, secret):
        out = masking.mask_text(text)
        assert secret not in out and self.MARK in out

    @pytest.mark.parametrize(
        "text",
        [
            "Read(~/.aws/**)",
            "Bash(npm run build)",
            "git commit -m 'fix the refresh logic'",
            "mkdir -p /tmp/a/b && make -pthread",
            "docker run -p8080:80 img",
            "ssh-keygen -t ed25519",
            "~/Projects/ai-runtime-monitor-enterprise/src/claude_monitoring/agents/readers",
            "/opt/homebrew/lib/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
            "ls /Users/me/Projects/some-long-directory-name-here/src",
            "aws s3 ls --profile prod-admin",
            "PATH=/usr/bin:/bin make",
            "node --max-old-space-size=4096 server.js",
        ],
    )
    def test_ordinary_text_and_paths_are_left_alone(self, text):
        assert masking.mask_text(text) == text

    def test_fail_closed_on_error(self, monkeypatch):
        monkeypatch.setattr(masking, "_PASSES", [lambda s: 1 / 0])
        assert masking.mask_text("anything PLANTED") == ""

    def test_non_string_input_is_empty(self):
        assert masking.mask_text(None) == ""


class TestGeneratedSecrets:
    """200 seeded random secrets in every supported form. No run of 8 characters may survive.

    A test that only looked for the whole secret would have passed the
    regression that returned the tail of one (commit 155fcc5).
    """

    FULL = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,}{:/+=_-.@%~"
    QUOTED_FORMS = (
        'tool --password="{s}" run',
        "tool --token '{s}' run",
        'DB_PASSWORD="{s}" ./run',
        "export API_KEY='{s}'",
        '{{"token": "{s}", "x": 1}}',
        "{{'client_secret': '{s}'}}",
        'password: "{s}"',
        "secret:   '{s}'",
        "vault write x password '{s}'",
        'curl -H "Authorization: Bearer {s}" https://x',
        "curl --user 'admin:{s}' https://x",
    )
    UNQUOTED_FORMS = (
        "tool --password={s} run",
        "tool --token {s} run",
        "tool --api-key={s}",
        "DB_PASSWORD={s} ./run",
        "aws configure set aws_secret_access_key {s}",
        "tool set api_key {s} --flag",
        "password: {s}",
        "AUTH_TOKEN {s}",
        "curl -H Authorization:{s} https://x",
        "curl -u user:{s} https://x",
        "https://user:{u}@host.example/path",
        "https://host.example/p?api_key={q}&x=1",
        "https://host.example/p?x=1&access_token={q}",
    )

    @staticmethod
    def _secrets():
        import random

        rng = random.Random(20261201)
        out = []
        for _ in range(200):
            length = rng.randint(12, 48)
            out.append("".join(rng.choice(TestGeneratedSecrets.FULL) for _ in range(length)))
        return out

    @staticmethod
    def _survivors(secret: str, masked: str) -> str | None:
        for i in range(len(secret) - 7):
            if secret[i : i + 8] in masked:
                return secret[i : i + 8]
        return None

    def test_quoted_forms_full_charset(self):
        failures = []
        for secret in self._secrets():
            for form in self.QUOTED_FORMS:
                quote = "'" if "'{s}'" in form or ":{s}'" in form else '"'
                value = secret.replace(quote, "")
                masked = masking.mask_text(form.format(s=value))
                if self._survivors(value, masked):
                    failures.append(form)
        assert not failures, f"{len(failures)} leaks; forms: {sorted(set(failures))}"

    def test_unquoted_forms(self):
        """Unquoted values exclude whitespace and ; & | ) which end a value for the shell itself."""
        failures = []
        for secret in self._secrets():
            value = secret  # the charset has no whitespace and none of ; & | )
            userinfo = "".join(c for c in value if c not in "/@:")
            query = "".join(c for c in value if c not in "&#")
            for form in self.UNQUOTED_FORMS:
                text = form.format(s=value, u=userinfo, q=query)
                planted = userinfo if "{u}" in form else query if "{q}" in form else value
                if len(planted) >= 8 and self._survivors(planted, masking.mask_text(text)):
                    failures.append(form)
        assert not failures, f"{len(failures)} leaks; forms: {sorted(set(failures))}"

    def test_the_generator_is_deterministic(self):
        assert self._secrets() == self._secrets() and len(set(self._secrets())) == 200


class TestReviewFindingsKnownShapes:
    """Independent review of T2+T3 (BLOCK, 2026-12-02): three known token shapes that leaked."""

    PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7/PLANTEDpemLINE1+abc/def0123456789"
    PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n{PEM_BODY[::-1]}\n-----END RSA PRIVATE KEY-----"

    @pytest.mark.parametrize(
        "text",
        [
            "cat > k.pem <<EOF\n{pem}\nEOF",
            "echo '{pem}' | ssh-add -",
            "printf '%s' \"{pem_one_line}\" > key",
            "cat > k.pem <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n",  # no END marker
            "-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----\n{body}\n-----END EC PRIVATE KEY-----\necho done",
        ],
    )
    def test_pem_private_key_is_masked_whole(self, text):
        planted = text.format(pem=self.PEM, pem_one_line=self.PEM.replace("\n", "\\n"), body=self.PEM_BODY)
        out = masking.mask_text(planted)
        assert "PLANTEDpem" not in out and self.PEM_BODY[:12] not in out and self.PEM_BODY[-12:] not in out
        assert masking.MARK in out

    def test_text_after_the_end_marker_survives(self):
        out = masking.mask_text(f"{self.PEM}\necho done")
        assert out.endswith("echo done")

    def test_public_key_and_certificate_blocks_are_left_alone(self):
        text = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
        assert masking.mask_text(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "export FOO={s}",
            "FOO={s} ./run",
            "X='{s}'",
            "tool --region={s}",
            "set x {s}",
            "echo {s}",
            "a={s};b=2",
        ],
    )
    @pytest.mark.parametrize("secret", [AWS_SECRET, "/" + AWS_SECRET[1:], "+" + AWS_SECRET[1:]])
    def test_forty_char_aws_secret_after_an_innocent_name(self, text, secret):
        assert len(secret) == 40
        out = masking.mask_text(text.format(s=secret))
        assert secret not in out and secret[4:20] not in out, out

    def test_ordinary_paths_after_equals_are_kept(self):
        for text in ("--root=/Users/me/Projects/some-project/src/main", "PYTHONPATH=/opt/homebrew/lib/python3.12/site-packages",
                     "cd ~/Projects/ai-runtime-monitor-enterprise/.claude/worktrees"):  # fmt: skip
            assert masking.mask_text(text) == text
