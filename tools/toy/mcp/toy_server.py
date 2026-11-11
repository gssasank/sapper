"""A minimal MCP server over stdio (newline-delimited JSON-RPC), standard library only.

The toy kit's side arm, for tests and `sapper kits check`: tools `echo` (returns its text),
`fail` (returns an error result) and `hang` (never answers). Not a CTF tool.
"""

import json
import sys
import time

TOOLS = [
    {"name": "echo", "description": "Return the given text unchanged.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "fail", "description": "Always returns an error (for plumbing tests).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "hang", "description": "Never answers (for plumbing tests of call timeouts).",
     "inputSchema": {"type": "object", "properties": {}}},
]


def reply(message_id, result=None, error=None):
    body = {"jsonrpc": "2.0", "id": message_id}
    body.update({"error": error} if error else {"result": result})
    sys.stdout.write(json.dumps(body) + "\n")
    sys.stdout.flush()


def handle(message):
    method, params = message.get("method"), message.get("params") or {}
    if "id" not in message:
        return  # a notification
    if method == "initialize":
        reply(message["id"], {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                              "capabilities": {"tools": {}}, "serverInfo": {"name": "toy", "version": "1.0"}})
    elif method == "tools/list":
        reply(message["id"], {"tools": TOOLS})
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name == "echo" and isinstance(args.get("text"), str):
            reply(message["id"], {"content": [{"type": "text", "text": "toy-echo: " + args["text"]}]})
        elif name == "echo":
            reply(message["id"], {"content": [{"type": "text", "text": "echo needs a text argument"}], "isError": True})
        elif name == "hang":
            time.sleep(3600)
        elif name == "fail":
            reply(message["id"], {"content": [{"type": "text", "text": "fail: failed as asked"}], "isError": True})
        else:
            reply(message["id"], error={"code": -32602, "message": f"unknown tool {name}"})
    elif method == "ping":
        reply(message["id"], {})
    else:
        reply(message["id"], error={"code": -32601, "message": f"unknown method {method}"})


for line in sys.stdin:
    line = line.strip()
    if line:
        try:
            handle(json.loads(line))
        except ValueError:
            continue
