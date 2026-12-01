import httpx

client = httpx.Client()
req = client.build_request(
    "POST",
    "http://example.com/v1/chat/completions",
    content=b'{"messages":[]}',
)
print("Has _content:", hasattr(req, "_content"))
print("stream type:", type(req.stream).__name__)
try:
    c = req.content
    print("content accessible: True, len:", len(c))
except Exception as e:
    print("content raises:", type(e).__name__, e)
