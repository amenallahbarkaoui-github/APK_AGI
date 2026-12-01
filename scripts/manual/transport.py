"""
Test at transport level - intercept actual bytes sent over the wire.
"""
import os, json, sys
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
from dotenv import load_dotenv
load_dotenv()

import httpx

class DebugTransport(httpx.BaseTransport):
    """Wraps the real transport to log what actually gets sent."""
    def __init__(self, transport):
        self._transport = transport

    def handle_request(self, request):
        # Read what the transport ACTUALLY receives
        body_parts = []
        for chunk in request.stream:
            body_parts.append(chunk)
        body = b"".join(body_parts)
        
        print(f"[TRANSPORT] URL: {request.url}", flush=True)
        print(f"[TRANSPORT] Body length: {len(body)}", flush=True)
        
        if b"chat/completions" in str(request.url).encode():
            data = json.loads(body)
            for i, msg in enumerate(data.get("messages", [])):
                if msg.get("role") == "assistant":
                    print(f"[TRANSPORT] msg[{i}]: reasoning_content={msg.get('reasoning_content')}, keys={list(msg.keys())}", flush=True)
        
        # Reconstruct stream for the real transport
        request.stream = httpx.ByteStream(body)
        return self._transport.handle_request(request)


# Test with direct httpx client
from openai import OpenAI
from apk_agent.config import AppConfig

config = AppConfig.load()

# Create a standard httpx.Client with our debug transport
real_transport = httpx.HTTPTransport()
debug_transport = DebugTransport(real_transport)

client = httpx.Client(transport=debug_transport)

openai_client = OpenAI(
    api_key=config.api_key,
    base_url=config.api_base_url,
    http_client=client,
)

messages = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "reasoning_content": ".",
        "tool_calls": [
            {
                "id": "call_abc123",
                "type": "function",
                "function": {
                    "name": "calculator",
                    "arguments": '{"expression": "2+2"}'
                }
            }
        ]
    },
    {
        "role": "tool",
        "tool_call_id": "call_abc123",
        "content": "4"
    },
]

print("--- Test 1: Pass reasoning_content DIRECTLY in messages dict ---")
try:
    response = openai_client.chat.completions.create(
        model=config.model_name,
        messages=messages,
        temperature=1.0,
        max_tokens=100,
    )
    print(f"SUCCESS: {response.choices[0].message.content[:100]}")
except Exception as e:
    print(f"FAILED: {e}")
