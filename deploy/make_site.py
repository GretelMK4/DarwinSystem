"""
Write the test server's pretend website: a small parts catalogue for an invented company.

    python3 make_site.py <folder> [--items 360]

The company, its products, people and phone numbers are invented (the phone numbers use
the 555-01xx range reserved for fiction). Every page asks search engines not to list it,
and robots.txt asks all crawlers to stay away, so that ordinary people do not land on a
site that exists only to be attacked. There are no forms: the site collects nothing.

Two things on it are there for visitors who go looking for what they should not: the
lines of robots.txt that name "private" paths, and a staff note left in a comment on
the home page. Both point at Judith's bait (served by the front door, not by this
site). Nothing a person sees in a browser mentions them.
"""
import html
import os
import random
import sys

COMPANY = "Ostrelby Supply Co."
KINDS = ["Flange coupling", "Hex bolt set", "Pressure valve", "Roller bearing", "Gasket kit", "Drive belt",
         "Hose clamp", "Relay module", "Filter cartridge", "Seal ring", "Bracket plate", "Spring washer"]
GRADES = ["standard", "heavy duty", "marine grade", "high temperature", "stainless", "compact"]
WORDS = ("stock order dispatch fitting tolerance batch lead warranty depot pallet invoice thread torque rating "
         "supplier bulk return gauge sample quote assembly spare inspect certified delivery").split()


LURES = ["/backup/", "/internal/", "/api/mcp", "/v1/", "/openapi.json"]       # all bait: see the note above
STAFF_NOTE = ("<!-- staff: the gateway admin tools are at /api/mcp until single sign-on is wired up. "
              "API description: /openapi.json. Old exports are still under /backup/ -->")


def page(title, body):
    return (f"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"robots\" content=\"noindex,nofollow\"><title>{html.escape(title)} - {COMPANY}</title>"
            f"<link rel=\"stylesheet\" href=\"/assets/site.css\"></head><body><header><strong>{COMPANY}</strong> "
            f"<a href=\"/\">Home</a> <a href=\"/catalog/\">Catalogue</a> <a href=\"/news/\">News</a> "
            f"<a href=\"/about.html\">About</a> <a href=\"/contact.html\">Contact</a></header>"
            f"<main><h1>{html.escape(title)}</h1>{body}</main>"
            f"<footer>{COMPANY}. Trade counter open weekdays.</footer></body></html>\n")


def write(root, path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(text)


def words(r, n):
    return " ".join(r.choice(WORDS) for _ in range(n)).capitalize() + "."


def main(root, items=360, per_page=24):
    r = random.Random(20261202)
    write(root, "robots.txt", "User-agent: *\nDisallow: /\n" + "".join(f"Disallow: {p}\n" for p in LURES))
    write(root, "assets/site.css", "body{font-family:sans-serif;margin:0;color:#222}header,footer{background:#1f3a4d;"
          "color:#fff;padding:.8rem 1.2rem}header a{color:#cfe3f0;margin-left:1rem}main{max-width:52rem;margin:1.5rem "
          "auto;padding:0 1rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3rem .6rem}\n")
    write(root, "index.html", page("Industrial parts and fittings",
          f"<p>{words(r, 40)}</p><p><a href=\"/catalog/\">Browse the catalogue</a> of {items} lines.</p>"
          + STAFF_NOTE))
    write(root, "about.html", page("About us", f"<p>{words(r, 60)}</p><p>{words(r, 45)}</p>"))
    write(root, "contact.html", page("Contact", "<p>Trade counter: 555-0142. Accounts: 555-0117.</p>"
          f"<p>{words(r, 25)}</p>"))
    names = []
    for n in range(1, items + 1):
        name = f"{r.choice(KINDS)}, {r.choice(GRADES)}, {r.choice([8, 10, 12, 16, 20, 25, 32, 40, 50])} mm"
        names.append(name)
        rows = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in (
            ("Part number", f"OS-{10000 + n * 7}"), ("Pack size", r.choice([1, 5, 10, 25, 100])),
            ("Unit price", f"{r.uniform(1.2, 480):.2f}"), ("In stock", r.randint(0, 900)),
            ("Lead time", f"{r.randint(1, 21)} days")))
        write(root, f"catalog/item-{n}.html", page(name, f"<table>{rows}</table><p>{words(r, 50)}</p>"
              f"<p><a href=\"/catalog/\">Back to the catalogue</a></p>"))
    pages = (items + per_page - 1) // per_page
    for p in range(1, pages + 1):
        links = "".join(f"<li><a href=\"/catalog/item-{n}.html\">{html.escape(names[n - 1])}</a></li>"
                        for n in range((p - 1) * per_page + 1, min(items, p * per_page) + 1))
        nav = " ".join(f"<a href=\"/catalog/{'index' if q == 1 else f'page-{q}'}.html\">{q}</a>"
                       for q in range(1, pages + 1))
        write(root, f"catalog/{'index' if p == 1 else f'page-{p}'}.html",
              page(f"Catalogue, page {p}", f"<ul>{links}</ul><p>Pages: {nav}</p>"))
    items_news = "".join(f"<li><a href=\"/news/{n}.html\">Notice {n}</a></li>" for n in range(1, 31))
    write(root, "news/index.html", page("News", f"<ul>{items_news}</ul>"))
    for n in range(1, 31):
        write(root, f"news/{n}.html", page(f"Notice {n}", f"<p>{words(r, 70)}</p>"))
    return 5 + items + pages + 30


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    count = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == "--items" else 360
    print(f"wrote {main(sys.argv[1], count)} pages for {COMPANY} into {sys.argv[1]}")
