"""Verify the upload CLI's transport and error handling."""

from types import SimpleNamespace

from click.testing import CliRunner

from phantommeet.cli import cli


def test_upload_cli_uses_https_and_scoped_credential(tmp_path, monkeypatch):
    source = tmp_path / "agenda.pdf"
    source.write_bytes(b"%PDF-1.7\n")
    credential = "a" * 43
    status = 201
    requests = []

    class Connection:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("meet.example.org", None, 120)

        def request(self, method, route, body, headers):
            requests.append((method, route, body.read(), headers))

        def getresponse(self):
            return SimpleNamespace(status=status)

        def close(self):
            pass

    monkeypatch.setattr("http.client.HTTPSConnection", Connection)
    runner = CliRunner()
    options = [
        "upload-media",
        "--room",
        "room-a",
        "--persona",
        "example",
        "--type",
        "pdf",
        "--alias",
        "agenda",
        str(source),
    ]
    endpoint = "https://meet.example.org/presenter-upload"
    env = {"PHANTOMMEET_UPLOAD_TOKEN": credential}
    result = runner.invoke(cli, [*options, "--endpoint", endpoint], env=env)
    assert result.exit_code == 0, result.output
    assert requests == [
        (
            "POST",
            "/presenter-upload/v1/catalog/room-a/example/pdf/agenda",
            b"%PDF-1.7\n",
            {
                "Authorization": f"Bearer {credential}",
                "Content-Length": "9",
                "Content-Type": "application/octet-stream",
            },
        )
    ]
    status = 403
    result = runner.invoke(cli, [*options, "--endpoint", endpoint], env=env)
    assert result.exit_code == 1
    assert "not authorized (HTTP 403)" in result.output
    result = runner.invoke(
        cli, [*options, "--endpoint", endpoint.replace("https:", "http:")], env=env
    )
    assert result.exit_code == 1
    assert "Expected an HTTPS upload endpoint" in result.output
    assert len(requests) == 2
