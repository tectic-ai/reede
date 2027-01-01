"""A made-up library, so the examples need no network. Replace it with your own search."""
from urllib.parse import urlsplit

from governed import tool

PAGES = {
    "https://library.example.com/ferry": "The harbour ferry runs every 15 minutes from 6:00 to 23:00.",
    "https://library.example.com/tickets": "A day ticket for the harbour ferry costs 9 EUR.",
    "https://forum.example.net/ferry": "Someone wrote that the ferry is free on Sundays.",
}


def search(query):
    words = query.lower().split()
    return {"urls": [url for url, text in PAGES.items() if any(word in text.lower() for word in words)]}


def read(url):
    return {"url": url, "text": PAGES.get(url, "page not found")}


SEARCH = tool("library/search", "Find pages. Returns their addresses.", search,
              host="library.example.com", query="string")
READ = tool("library/read", "Read one page by its address.", read,
            host=lambda url: urlsplit(url).hostname or "none", url="string")

# Two tools and the model, 20 credits, and one host: pages anywhere else are refused.
POLICY = """
budget_credits = 20
hitl_above_credits = 10
egress_allowlist = ["library.example.com"]

[[resource_grants]]
resource = "library/*"
actions = ["invoke"]

[[resource_grants]]
resource = "model/*"
actions = ["invoke"]
"""
