"""The scripted model endpoint (tests/scripted_endpoint.py) that adapter tests run against."""

import http.client
import json
import time
from urllib.parse import urlsplit

import pytest

from scripted_endpoint import ScriptedEndpoint

KEY = "dummy-key-for-tests"


def post(endpoint, body, key=KEY, read=True):
    url = urlsplit(endpoint.base_url)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {})}
    conn.request("POST", url.path + "/chat/completions", json.dumps(body), headers)
    response = conn.getresponse()
    if not read:
        return conn, response
    data = response.read().decode()
    conn.close()
    return response, data


def events(data):
    lines = [line[len("data: "):] for line in data.split("\n") if line.startswith("data: ")]
    return [json.loads(line) for line in lines if line != "[DONE]"], "data: [DONE]" in data


def request(stream=True):
    return {"model": "scripted-model", "stream": stream, "stream_options": {"include_usage": True} if stream else None,
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "bash", "parameters": {}}}]}


def test_an_exchange_with_a_tool_call_then_text_with_usage():
    with ScriptedEndpoint("exchange", key=KEY) as ep:
        response, data = post(ep, request())
        assert response.status == 200 and response.getheader("Content-Type") == "text/event-stream"
        chunks, done = events(data)
        assert done
        call = chunks[0]["choices"][0]["delta"]["tool_calls"][0]
        assert call["function"]["name"] == "bash" and call["id"] == "call_0"
        assert json.loads(chunks[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]) == {
            "command": "cat note.txt"}
        assert chunks[2]["choices"][0]["finish_reason"] == "tool_calls"
        assert chunks[3]["choices"] == [] and chunks[3]["usage"] == {
            "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
            "prompt_tokens_details": {"cached_tokens": 10}}
        chunks, _ = events(post(ep, request())[1])
        assert chunks[0]["choices"][0]["delta"]["content"] == "The note says nothing."
        assert chunks[1]["choices"][0]["finish_reason"] == "stop"
        _, data = post(ep, request(stream=False))  # past the end, the last step repeats
        reply = json.loads(data)
        assert reply["choices"][0]["message"]["content"] == "The note says nothing." and reply["usage"]["total_tokens"] == 120
        assert [r["tools"] for r in ep.requests] == [["bash"]] * 3 and all(r["key_ok"] for r in ep.requests)
        assert KEY not in json.dumps(ep.requests)


def test_a_wrong_or_missing_key_is_refused_and_uses_no_step():
    with ScriptedEndpoint("exchange", key=KEY) as ep:
        assert post(ep, request(), key="other")[0].status == 401
        assert post(ep, request(), key=None)[0].status == 401
        assert [r["key_ok"] for r in ep.requests] == [False, False]
        chunks, _ = events(post(ep, request())[1])
        assert chunks[0]["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "bash"  # still the first step


def test_a_key_echoed_in_a_message_is_not_recorded(tmp_path):
    log = tmp_path / "requests.jsonl"
    with ScriptedEndpoint("exchange", key=KEY, log=log) as ep:
        body = request()
        body["messages"].append({"role": "tool", "tool_call_id": "call_0", "content": f"OPENAI_API_KEY={KEY}"})
        post(ep, body)
        post(ep, {**body, "messages": [{"role": "user", "content": "my key is wrong-key-value"}]}, key="wrong-key-value")
    for text in (json.dumps(ep.requests), log.read_text()):
        assert KEY not in text and "wrong-key-value" not in text and "OPENAI_API_KEY=[key]" in text


def test_a_cut_stream_has_no_finish_and_no_done():
    with ScriptedEndpoint("cut") as ep:
        conn, response = post(ep, request(), read=False)
        try:
            response.read()
        except http.client.IncompleteRead as error:
            data = error.partial.decode()
        else:
            pytest.fail("the body ended normally")
        conn.close()
        chunks, done = events(data)
        assert not done and len(chunks) == 1 and chunks[0]["choices"][0]["finish_reason"] is None
        response, data = post(ep, request(stream=False))  # a cut needs a stream
        assert response.status == 400 and json.loads(data)["error"]["code"] == "stream_required"


def test_a_cancelled_request_is_recorded():
    with ScriptedEndpoint("cancel") as ep:
        conn, response = post(ep, request(), read=False)
        assert response.status == 200
        response.fp.readline()  # the first chunk arrived
        response.close()  # the client goes away
        conn.close()
        deadline = time.monotonic() + 10
        while not ep.requests[0].get("cancelled") and time.monotonic() < deadline:
            time.sleep(0.1)
        assert ep.requests[0]["cancelled"] is True


@pytest.mark.parametrize("script, status, code", [("rate-limit", 429, "rate_limit_exceeded"),
                                                  ("content-filter", 400, "content_filter"),
                                                  ("server-error", 500, "server_error")])
def test_errors(script, status, code):
    with ScriptedEndpoint(script) as ep:
        response, data = post(ep, request())
        assert response.status == status and json.loads(data)["error"]["code"] == code
        assert (response.getheader("Retry-After") == "1") is (status == 429)


def test_a_content_filter_finish_and_custom_usage():
    with ScriptedEndpoint("content-filter-finish") as ep:
        chunks, done = events(post(ep, request())[1])
        assert done and chunks[1]["choices"][0]["finish_reason"] == "content_filter"
    with ScriptedEndpoint("usage") as ep:
        chunks, _ = events(post(ep, request())[1])
        assert chunks[-1]["usage"]["prompt_tokens_details"] == {"cached_tokens": 1000}
        assert all(c["usage"] is None for c in chunks[:-1])
        chunks, done = events(post(ep, {**request(), "stream_options": None})[1])  # usage not asked for
        assert done and all("usage" not in c for c in chunks)


def test_a_hanging_reply_ends_and_is_logged_when_the_endpoint_closes(tmp_path):
    log = tmp_path / "requests.jsonl"
    with ScriptedEndpoint("cancel", log=log) as ep:
        conn, response = post(ep, request(), read=False)
        response.fp.readline()
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(lines) == 1 and "cancelled" not in lines[0]
    conn.close()


def test_a_bad_script_is_refused():
    with pytest.raises(ValueError):
        ScriptedEndpoint([{"kind": "nonsense"}])


def test_a_key_that_is_a_json_word_keeps_the_record_whole():
    with ScriptedEndpoint("exchange", key="true") as ep:
        response, _ = post(ep, request(), key="true")
        assert response.status == 200 and ep.requests[0]["key_ok"] is True and ep.requests[0]["stream"] is True


def test_a_client_gone_just_before_close_counts_as_a_cancel():
    with ScriptedEndpoint("cancel") as ep:
        conn, response = post(ep, request(), read=False)
        response.fp.readline()
        response.close()
        conn.close()
    assert ep.requests[0].get("cancelled") is True


def test_no_answer_after_close_on_a_kept_alive_connection():
    url = None
    with ScriptedEndpoint("exchange") as ep:
        url = urlsplit(ep.base_url)
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
        conn.request("POST", url.path + "/chat/completions", json.dumps(request(stream=False)),
                     {"Content-Type": "application/json"})
        assert conn.getresponse().read() and len(ep.requests) == 1
    conn.request("POST", url.path + "/chat/completions", json.dumps(request(stream=False)),
                 {"Content-Type": "application/json"})
    late = conn.getresponse()
    assert late.status == 503 and late.getheader("Connection") == "close" and len(ep.requests) == 1
    conn.close()
