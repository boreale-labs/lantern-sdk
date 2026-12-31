#!/usr/bin/env python3
"""Writes the specification's test vectors as a C header, for the C tests:

    python3 vectors.py --spec SPEC --out vectors.h

spec/vectors/signatures.json (signed requests, § 5.4), spki.json (the
server's key, § 5.3), paths.json (§ 8.2) and those of later drafts become arrays of structs, every
string a C literal. Standard library only.
"""
import argparse
import base64
import json
from pathlib import Path


def c_string(value):
    """A C string literal: printable ASCII as is, every other byte in octal.

    A digit right after an octal escape starts a new literal ("\\012" "8"):
    the escape stops at three digits anyway, but MSVC warns (C4125)."""
    out = ['"']
    escaped = False
    for byte in value.encode("utf-8"):
        char = chr(byte)
        if escaped and char.isdigit():
            out.append('" "')
        escaped = False
        if char in '"\\':
            out.append("\\" + char)
        elif 0x20 <= byte < 0x7F and char != "?":
            out.append(char)
        else:
            out.append(f"\\{byte:03o}")
            escaped = True
    out.append('"')
    return "".join(out)


def der(pem):
    """The certificate of a PEM text, in hex."""
    body = pem.split("-----BEGIN CERTIFICATE-----")[1].split("-----END CERTIFICATE-----")[0]
    return base64.b64decode("".join(body.split())).hex()


def request_fields(request):
    headers = request.get("headers", {})
    return ", ".join([
        c_string(request.get("name", "")),
        c_string(request["method"]),
        c_string(request["uri"]),
        c_string(request.get("body", "")),
        c_string(headers.get("Authorization", "")),
        c_string(headers.get("Content-Digest", "")),
        c_string(headers.get("Signature-Input", "")),
        c_string(headers.get("Signature", "")),
        c_string(request.get("signature_base", "")),
    ])


DISPLAYS = ["list", "brief", "banner", "poster"]
ACTIONS = ["open_title", "open_homebrew", "get_title", "open_screen", "answer", "link"]
SCREENS = ["updates", "downloads", "requests", "account", "telemetry"]


def telemetry(lines, vectors):
    """§ 5.10: the minutes of a week, what to ask and to send, the documents and the entries (telemetry.json)."""
    sections = ["system", "apps", "homebrew", "play"]
    uses = ["view", "statistics", "messages", "rankings", "downloads", "history"]

    def text(value):
        return c_string(json.dumps(value, separators=(",", ":")))

    def bits(chosen, names):
        return sum(1 << names.index(name) for name in chosen)

    def yes(value):
        return "true" if value else "false"

    def choice(value):
        if value is None:
            return "{ 0, 0, 0, false, 0, 0 }"
        history = "history" in value["uses"]
        days = value.get("history_days", 0)
        return (
            f"{{ sizeof(lantern_telemetry_choice), {bits(value['sections'], sections)}, {bits(value['uses'], uses)}, "
            f"{yes(history and days is None)}, {days or 0 if history else 0}, {value.get('rankings_accounts') or 0} }}"
        )

    lines.append("typedef struct minutes_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* document;")
    lines.append("    const char* title_id;")
    lines.append("    const char* week;")
    lines.append("    bool known;")
    lines.append("    uint64_t minutes;")
    lines.append("    bool whole;")
    lines.append("} minutes_case;")
    lines.append("static const minutes_case minutes_cases[] = {")
    for case in vectors["minutes"]:
        lines.append(
            f"    {{ {c_string(case['name'])}, {text(vectors['sent'][case['document']])}, {c_string(case['title_id'])}, "
            f"{c_string(case['week'])}, {yes(case['minutes'] is not None)}, {case['minutes'] or 0}, {yes(case['whole'])} }},"
        )
    lines.append("};")
    lines.append("")
    lines.append("typedef struct telemetry_plan_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* handshake;")
    lines.append("    const char* agreed; /* NULL: never asked */")
    lines.append("    lantern_telemetry_choice ask; /* a struct_size of 0: nothing */")
    lines.append("    lantern_telemetry_choice send;")
    lines.append("} telemetry_plan_case;")
    lines.append("static const telemetry_plan_case telemetry_plan_cases[] = {")
    for case in vectors["plans"]:
        limits = {
            "telemetry_history_days": case["history_days"],
            "rankings_accounts": case["rankings_accounts"],
        }
        hello = {
            "schema": 1,
            "uid": "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14",
            "name": "Living room shelf",
            "base": "/api/lantern",
            "versions": [1],
            "platforms": ["switch"],
            "account": {"state": "active", "scopes": ["account"], "bound": False},
            "features": {"library": 1, "telemetry": 1},
            "telemetry": case["telemetry"],
            "limits": {name: value for name, value in limits.items() if value is not None},
        }
        agreed = "NULL"
        if case["agreed"] is not None:
            agreed = text({"schema": 1, "consent": "Zk3vQ0s1T9bXhR7mWc2LpA", **case["agreed"]})
        lines.append(
            f"    {{ {c_string(case['name'])}, {text(hello)}, {agreed}, {choice(case['ask'])}, {choice(case['send'])} }},"
        )
    lines.append("};")
    lines.append("")
    lines.append("typedef struct telemetry_document_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* document;")
    lines.append("    bool good;")
    lines.append("} telemetry_document_case;")
    lines.append("static const telemetry_document_case telemetry_document_cases[] = {")
    for case in vectors["documents"]:
        lines.append(f"    {{ {c_string(case['name'])}, {text(case['document'])}, {yes('kept' in case)} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct telemetry_entry_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* entry;")
    lines.append("    size_t uses;")
    lines.append("    size_t sections;")
    lines.append("} telemetry_entry_case;")
    lines.append("static const telemetry_entry_case telemetry_entry_cases[] = {")
    for case in vectors["entries"]:
        entry = case["entry"]
        lines.append(f"    {{ {c_string(case['name'])}, {text(entry)}, {len(entry['uses'])}, {len(entry['sections'])} }},")
    lines.append("};")
    lines.append("")


def transfers(lines, vectors):
    """§ 6.7 and § 5.10: what a client reads of Lantern-Pace, and what slows its downloads (transfers.json)."""
    causes = ["network", "limited", "busy", "cold", "processing", "storage"]
    week = c_string("2026-W52")

    def download(value):
        spent = ", ".join(str(value["spent"].get(cause, 0) * 1000) for cause in causes)
        link = ["", "wifi", "wired"].index(value.get("link", ""))
        storage = ["", "internal", "card"].index(value.get("storage", ""))
        bars = f"true, {value['bars']}" if "bars" in value else "false, 0"
        return f"{{ {value['bytes']}, {value['seconds'] * 1000}, {{ {spent} }}, {week}, {link}, {storage}, {bars} }}"

    def group(value):
        slowed = ", ".join(str(value["slowed_by"].get(cause, 0)) for cause in causes)
        return (
            f"{{ {c_string(value.get('link', ''))}, {c_string(value.get('storage', ''))}, {value.get('bars', -1)}, "
            f"{value['downloads']}, {value['rate']}, {{ {slowed} }} }}"
        )

    lines.append("typedef struct pace_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* header; /* NULL: absent */")
    lines.append("    lantern_pace reads;")
    lines.append("} pace_case;")
    lines.append("static const pace_case pace_cases[] = {")
    for case in vectors["pace"]:
        header = "NULL" if case["value"] is None else c_string(case["value"])
        reads = case["reads"] or {}
        word = ["", "limited", "busy", "cold"].index(reads.get("word", ""))
        on = ["", "account", "device"].index(reads.get("on", ""))
        lines.append(f"    {{ {c_string(case['name'])}, {header}, {{ {word}, {on}, {reads.get('for', 0)} }} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct cause_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    lantern_measured_download download;")
    lines.append("    lantern_slow_cause cause; /* -1: none */")
    lines.append("} cause_case;")
    lines.append("static const cause_case cause_cases[] = {")
    for case in vectors["causes"]:
        cause = -1 if case["cause"] is None else causes.index(case["cause"])
        lines.append(f"    {{ {c_string(case['name'])}, {download(case['download'])}, {cause} }},")
    lines.append("};")
    lines.append("")
    most = max(len(case["downloads"]) for case in vectors["sections"])
    groups = max(len(case["groups"]) for case in vectors["sections"])
    lines.append("typedef struct transfer_group")
    lines.append("{")
    lines.append("    const char* link;")
    lines.append("    const char* storage;")
    lines.append("    int bars; /* -1: none */")
    lines.append("    uint64_t downloads;")
    lines.append("    uint64_t rate;")
    lines.append("    uint64_t slowed_by[LANTERN_SLOW_CAUSES];")
    lines.append("} transfer_group;")
    lines.append("typedef struct transfers_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    size_t download_count;")
    lines.append(f"    lantern_measured_download downloads[{most}];")
    lines.append("    size_t group_count;")
    lines.append(f"    transfer_group groups[{groups}];")
    lines.append("} transfers_case;")
    lines.append("static const transfers_case transfers_cases[] = {")
    empty = "{ 0, 0, { 0, 0, 0, 0, 0, 0 }, NULL, 0, 0, false, 0 }"
    nothing = "{ NULL, NULL, 0, 0, 0, { 0, 0, 0, 0, 0, 0 } }"
    for case in vectors["sections"]:
        downloads = ", ".join([download(one) for one in case["downloads"]] or [empty])
        wanted = ", ".join([group(one) for one in case["groups"]] or [nothing])
        lines.append(
            f"    {{ {c_string(case['name'])}, {len(case['downloads'])}, {{ {downloads} }}, "
            f"{len(case['groups'])}, {{ {wanted} }} }},"
        )
    lines.append("};")
    lines.append("")


def messages(lines, vectors, problems):
    """§ 5.9: what a message holds beyond its text (messages.json), each in a message of the server."""
    def document(**members):
        message = {"schema": 1, "id": "m_61", "from": "server", "created": "2026-12-22T18:00:00Z", "body": "x", "level": "info"}
        return c_string(json.dumps(dict(message, **members), separators=(",", ":")))

    def bits(chosen, names):
        return sum(1 << names.index(name) for name in chosen if name in names)

    def yes(value):
        return "true" if value else "false"

    lines.append("typedef struct rich_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* message;")
    lines.append("    const char* plain; /* NULL: a reader shows `body` */")
    lines.append("} rich_case;")
    lines.append("static const rich_case rich_cases[] = {")
    for case in vectors["rich"]:
        if case["readable"] and case["plain"] is None:
            continue  # what a server alone refuses
        plain = "NULL" if case["plain"] is None else c_string(case["plain"])
        lines.append(f"    {{ {c_string(case['name'])}, {document(rich=case['rich'])}, {plain} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct link_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* url;")
    lines.append("    const char* host; /* NULL: no button */")
    lines.append("} link_case;")
    lines.append("static const link_case link_cases[] = {")
    for case in vectors["links"]:
        host = "NULL" if case["host"] is None else c_string(case["host"])
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(case['url'])}, {host} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct shown_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* message;")
    lines.append("    lantern_message_abilities client;")
    lines.append("    lantern_shown_message shown;")
    lines.append("} shown_case;")
    lines.append("static const shown_case shown_cases[] = {")
    for case in vectors["shown"]:
        client, shown = case["client"], case["shown"]
        places = shown["actions"]
        places = ", ".join(str(place) for place in places + [0] * (3 - len(places)))
        lines.append(f"    {{ {c_string(case['name'])}, {document(**case['message'])},")
        lines.append(f"        {{ sizeof(lantern_message_abilities), {bits(client['actions'], ACTIONS)}, "
                     f"{bits(client['screens'], SCREENS)}, {bits([client['most']], DISPLAYS)}, "
                     f"{yes(client['opening'])}, {yes(client['playing'])} }},")
        lines.append(f"        {{ sizeof(lantern_shown_message), {c_string(shown['level'])}, {yes(shown['badge'])}, "
                     f"{bits([shown['display']], DISPLAYS)}, {yes(shown['text'] == 'rich')}, {{ {places} }}, "
                     f"{len(shown['actions'])}, {yes(shown['stop'])} }} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct message_image_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* message; /* whose image it is */")
    lines.append("    const char* data; /* hex */")
    lines.append("    lantern_icon_problem problem;")
    lines.append("} message_image_case;")
    lines.append("static const message_image_case message_image_cases[] = {")
    for case in vectors["images"]:
        image = dict(case["image"], url=f"/api/lantern/v1/messages/images/{case['image']['sha256']}")
        lines.append(f"    {{ {c_string(case['name'])}, {document(image=image)}, "
                     f"{c_string(base64.b64decode(case['data']).hex())}, LANTERN_ICON_{problems[case['problem']]} }},")
    lines.append("};")
    lines.append("")


def groups(lines, vectors):
    """§ 28: one account's devices together."""
    data = json.loads((vectors / "groups.json").read_text(encoding="utf-8"))

    def text(value):
        return "NULL" if value is None else c_string(value)

    def yes(value):
        return "true" if value else "false"

    def number(value):
        return f"{0 if value is None else value}U"

    def table(kind, name, members, rows):
        lines.append(f"typedef struct {kind}")
        lines.append("{")
        lines.extend(f"    {member};" for member in members)
        lines.append(f"}} {kind};")
        lines.append(f"static const {kind} {name}[] = {{")
        lines.extend(f"    {{ {', '.join(row)} }}," for row in rows)
        lines.append("};")

    def array(values, empty="NULL"):
        return "{ " + ", ".join(values) + " }" if values else "{ " + empty + " }"

    table("group_key_case", "group_key_cases",
          ["const char* save_key", "const char* key_id", "const char* homebrew", "const char* group_key"],
          [[text(k[m]) for m in ("save_key", "key_id", "homebrew", "group_key")] for k in data["keys"]])
    table("group_sealed_case", "group_sealed_cases",
          ["const char* name", "const char* save_key", "const char* homebrew", "const char* device_id",
           "const char* document", "uint64_t seq", "const char* nonce", "const char* plaintext",
           "const char* sealed"],
          [[text(v["name"]), text(v["save_key"]), text(v["homebrew"]), text(v["device_id"]), text(v["document"]),
            number(v["seq"]), text(v["nonce"]), text(v["plaintext"]), text(v["sealed"])] for v in data["sealed"]])
    assert not any(v["opens"] for v in data["refused"])
    table("group_refused_case", "group_refused_cases",
          ["const char* name", "const char* save_key", "const char* homebrew", "const char* device_id",
           "const char* document", "uint64_t seq", "const char* sealed"],
          [[text(v["name"]), text(v["save_key"]), text(v["homebrew"]), text(v["device_id"]), text(v["document"]),
            number(v["seq"]), text(v["sealed"])] for v in data["refused"]])
    table("group_takes_case", "group_takes_cases", ["uint64_t highest", "uint64_t seq", "bool takes"],
          [[number(v["highest"]), number(v["seq"]), yes(v["takes"])] for v in data["takes"]])
    table("group_seq_case", "group_seq_cases", ["uint64_t last", "int64_t now", "uint64_t seq"],
          [[number(v["last"]), str(v["now"]), number(v["seq"])] for v in data["seqs"]])
    table("group_away_case", "group_away_cases",
          ["uint32_t every", "bool has_quiet", "uint64_t quiet", "bool away"],
          [[number(v["every"]), yes(v["quiet"] is not None), number(v["quiet"]), yes(v["away"])]
           for v in data["aways"]])

    def turns(value):
        return array([f"{{ {text(name)}, {seq}U }}" for name, seq in value.items()], "{ NULL, 0U }")

    table("group_resend_case", "group_resend_cases",
          ["lantern_group_turn sent[4]", "size_t sent_count", "lantern_group_turn listed[4]", "size_t listed_count",
           "const char* again[4]", "size_t again_count"],
          [[turns(v["sent"]), str(len(v["sent"])), turns(v["listed"]), str(len(v["listed"])),
            array([text(n) for n in v["again"]]), str(len(v["again"]))] for v in data["resends"]])
    table("group_answer_case", "group_answer_cases",
          ["const char* name", "uint16_t status", "const char* code", "bool took_part", "bool has_offered",
           "uint64_t offered", "const char* is"],
          [[text(v["name"]), number(v["status"]), text(v["code"]), yes(v["took_part"]),
            yes(v["offered"] is not None), number(v["offered"]), text(v["is"])] for v in data["answers"]])
    table("group_member_case", "group_member_cases",
          ["const char* name", "const char* confirmed[4]", "size_t confirmed_count",
           "lantern_group_binding devices[4]", "size_t device_count", "const char* own", "const char* member",
           "const char* device_id", "const char* does"],
          [[text(v["name"]), array([text(m) for m in v["confirmed"]]), str(len(v["confirmed"])),
            array([f"{{ {text(m)}, {text(d)} }}" for m, d in v["devices"].items()], "{ NULL, NULL }"), str(len(v["devices"])),
            text(v["own"]), text(v["member"]), text(v["device_id"]), text(v["does"])] for v in data["members"]])
    table("group_minutes_case", "group_minutes_cases",
          ["const char* name", "bool has_taken", "uint64_t taken", "bool has_told[4]", "uint64_t told[4]",
           "size_t told_count", "bool has_keeps", "uint64_t keeps"],
          [[text(v["name"]), yes(v["taken"] is not None), number(v["taken"]),
            array([yes(t is not None) for t in v["told"]]), array([number(t) for t in v["told"]]),
            str(len(v["told"])), yes(v["keeps"] is not None), number(v["keeps"])] for v in data["minutes"]])


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--spec", required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()
    vectors = Path(args.spec) / "vectors"
    signatures = json.loads((vectors / "signatures.json").read_text(encoding="utf-8"))
    spki = json.loads((vectors / "spki.json").read_text(encoding="utf-8"))
    paths = json.loads((vectors / "paths.json").read_text(encoding="utf-8"))

    lines = [
        "/* Generated by c/tests/support/vectors.py from spec/vectors: do not edit. */",
        "#ifndef LANTERN_TEST_VECTORS_H",
        "#define LANTERN_TEST_VECTORS_H",
        "",
        "#include <stdbool.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#include <lantern/lantern.h>",
        "",
        "typedef struct signed_request",
        "{",
        "    const char* name;",
        "    const char* method;",
        "    const char* uri;",
        "    const char* body;",
        "    const char* authorization;",
        "    const char* content_digest;",
        "    const char* signature_input;",
        "    const char* signature;",
        "    const char* signature_base;",
        "} signed_request;",
        "",
        "typedef struct refused_request",
        "{",
        "    const char* name;",
        "    signed_request request;",
        "    const char* code;",
        "    const char* after; /* an accepted request's name sent first, or \"\" */",
        "} refused_request;",
        "",
        f"static const char* const vector_seed = {c_string(signatures['key']['seed'])};",
        f"static const char* const vector_keyid = {c_string(signatures['key']['keyid'])};",
        f"static const char* const vector_fingerprint = {c_string(signatures['key']['short_fingerprint'])};",
        f"static const int64_t vector_server_time = {int(signatures['server_time'])};",
        f"static const uint32_t vector_skew = {int(signatures['skew'])}U;",
        "",
        "static const signed_request accepted_requests[] = {",
    ]
    for request in signatures["accepted"]:
        lines.append(f"    {{ {request_fields(request)} }},")
    lines.append("};")
    lines.append("")
    lines.append("static const refused_request refused_requests[] = {")
    for refused in signatures["refused"]:
        after = refused.get("after", [])
        lines.append(f"    {{ {c_string(refused['name'])}, {{ {request_fields(refused['request'])} }}, "
                     f"{c_string(refused['code'])}, {c_string(after[0] if after else '')} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct spki_vector")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* pem;")
    lines.append("    const char* spki_sha256;")
    lines.append("    const char* short_form;")
    lines.append("    const char* der; /* the certificate, hex */")
    lines.append("} spki_vector;")
    lines.append("")
    lines.append("static const spki_vector spki_vectors[] = {")
    for cert in spki["certificates"]:
        lines.append(f"    {{ {c_string(cert['name'])}, {c_string(cert['pem'])}, {c_string(cert['spki_sha256'])}, "
                     f"{c_string(cert['short'])} , {c_string(der(cert['pem']))} }},")
    lines.append("};")
    lines.append("")
    lines.append("typedef struct path_vector")
    lines.append("{")
    lines.append("    const char* path;")
    lines.append("    size_t size; /* a path may hold a NUL */")
    lines.append("    bool accepted;")
    lines.append("    const char* why;")
    lines.append("} path_vector;")
    lines.append("")
    lines.append("static const path_vector path_vectors[] = {")
    for path in paths["paths"]:
        lines.append(f"    {{ {c_string(path['path'])}, {len(path['path'].encode('utf-8'))}U, "
                     f"{'true' if path['accepted'] else 'false'}, "
                     f"{c_string(path['why'])} }},")
    lines.append("};")
    lines.append("")
    # Saves between consoles (§ 9.6): each set of backups as a listing the C client reads
    lineage = json.loads((vectors / "save-lineage.json").read_text(encoding="utf-8"))

    def listing(entries, sealed=None):
        saves = []
        for given in entries:
            entry = {"platform": "switch", "title_id": "0100ABCD00010000", "save_id": "s_09",
                     "created": "2026-12-30T09:00:00Z", "size": 104, "sha256": "0" * 64, **given}
            if sealed is not None:
                entry["sealed"] = sealed
            saves.append(entry)
        return c_string(json.dumps({"schema": 1, "saves": saves}, separators=(",", ":")))

    lines.append(f"static const char* const lineage_key = {c_string(lineage['save_key'])};")
    lines.append("typedef struct save_contents_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    size_t count;")
    lines.append("    struct")
    lines.append("    {")
    lines.append("        const char* path;")
    lines.append("        const char* bytes; /* hex */")
    lines.append("    } files[4];")
    lines.append("    const char* content_sha256;")
    lines.append("} save_contents_case;")
    lines.append("static const save_contents_case save_contents_cases[] = {")
    for case in lineage["contents"]:
        assert len(case["files"]) <= 4
        files = ", ".join(f"{{ {c_string(path)}, {c_string(data)} }}" for path, data in case["files"].items())
        lines.append(f"    {{ {c_string(case['name'])}, {len(case['files'])}U, {{ {files or '{ NULL, NULL }'} }}, "
                     f"{c_string(case['content_sha256'])} }},")
    lines.append("};")
    sealed = lineage["sealed"]
    block = json.loads(sealed["block"])
    lines.append(f"static const char* const sealed_listing = {listing([sealed['entry']], sealed['sealed'])};")
    lines.append(f"static const char* const sealed_text = {c_string(sealed['sealed'])};")
    lines.append(f"static const char* const sealed_file_key = {c_string(sealed['file_key'])};")
    lines.append(f"static const char* const sealed_wrap_nonce = {c_string(sealed['wrap_nonce'])};")
    lines.append(f"static const char* const sealed_person = {c_string(block['person'])};")
    lines.append(f"static const char* const sealed_name = {c_string(block['name'])};")
    lines.append("typedef struct copy_block")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* listing;")
    lines.append("    const char* sealed;")
    lines.append("    const char* copy; /* NULL when absent */")
    lines.append("    const char* copy_parents; /* joined by commas; NULL when absent */")
    lines.append("} copy_block;")
    lines.append("static const copy_block copy_blocks[] = {")
    for case in lineage["copies"]:
        copy = "NULL" if case["copy"] is None else c_string(case["copy"])
        line = "NULL" if case["copy_parents"] is None else c_string(",".join(case["copy_parents"]))
        lines.append(f"    {{ {c_string(case['name'])}, {listing([sealed['entry']], case['sealed'])}, "
                     f"{c_string(case['sealed'])}, {copy}, {line} }},")
    lines.append("};")
    lines.append("typedef struct refused_block")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* listing;")
    lines.append("} refused_block;")
    lines.append("static const refused_block refused_blocks[] = {")
    for case in lineage["refused"]:
        lines.append(f"    {{ {c_string(case['name'])}, {listing([case['entry']], case['sealed'])} }},")
    lines.append("};")
    lines.append("typedef struct conclude_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* listing;")
    lines.append('    const char* base; /* "" for none */')
    lines.append("    const char* concludes;")
    lines.append("    const char* of; /* ids separated by commas */")
    lines.append("} conclude_case;")
    lines.append("static const conclude_case conclude_cases[] = {")
    for case in lineage["cases"]:
        of = case["of"] if isinstance(case["of"], str) else ",".join(case["of"])
        lines.append(f"    {{ {c_string(case['name'])}, {listing(case['backups'])}, {c_string(case['base'] or '')}, "
                     f"{c_string(case['concludes'])}, {c_string(of)} }},")
    lines.append("};")
    lines.append("")
    # Draft 0.5: grants, sync's merge, a static library's paths, encrypted saves
    grants = json.loads((vectors / "grants.json").read_text(encoding="utf-8"))
    merge = json.loads((vectors / "sync-merge.json").read_text(encoding="utf-8"))
    layout = json.loads((vectors / "static-layout.json").read_text(encoding="utf-8"))
    saves = json.loads((vectors / "encrypted-saves.json").read_text(encoding="utf-8"))
    import base64

    def key_hex(text):
        return base64.b64decode(text).hex()

    lines.append("typedef struct grant_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* grant;")
    lines.append("    const char* path_sha256;")
    lines.append("    int64_t peer_time;")
    lines.append("    const char* server_uid;")
    lines.append("    const char* server_key; /* hex */")
    lines.append("    bool serves;")
    lines.append("} grant_case;")
    lines.append("")
    lines.append(f"static const char* const grant_public_key = {c_string(key_hex(grants['key']['public_key']))};")
    lines.append("static const grant_case grant_cases[] = {")
    for case in grants["cases"]:
        (uid, key), = case["servers"].items()
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(case['grant'])}, {c_string(case['path_sha256'])}, "
                     f"{int(case['peer_time'])}, {c_string(uid)}, {c_string(key_hex(key))}, "
                     f"{'true' if case['serves'] else 'false'} }},")
    lines.append("};")
    lines.append("")

    def item(value):
        """(value JSON or "", deleted, updated) of a merge's item."""
        if value is None:
            return None
        raw = json.dumps(value["value"], separators=(",", ":"), ensure_ascii=False) if "value" in value else ""
        return raw, bool(value.get("deleted")), value["updated"]

    lines.append("typedef struct merge_item")
    lines.append("{")
    lines.append("    bool present;")
    lines.append("    const char* value; /* JSON, \"\" for a deletion */")
    lines.append("    bool deleted;")
    lines.append("    const char* updated;")
    lines.append("} merge_item;")
    lines.append("")
    lines.append("typedef struct merge_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    merge_item have;")
    lines.append("    merge_item sent;")
    lines.append("    bool replaced;")
    lines.append("    const char* kept_updated;")
    lines.append("    const char* canonical_have; /* \"\" when the vector gives none */")
    lines.append("    const char* canonical_sent;")
    lines.append("} merge_case;")
    lines.append("")

    def c_item(value):
        got = item(value)
        if got is None:
            return '{ false, "", false, "" }'
        raw, deleted, updated = got
        return f"{{ true, {c_string(raw)}, {'true' if deleted else 'false'}, {c_string(updated)} }}"

    lines.append(f"static const char* const merge_server_time = {c_string(merge['server_time'])};")
    lines.append(f"static const int64_t merge_skew = {int(merge['skew'])};")
    lines.append("static const merge_case merge_cases[] = {")
    for case in merge["cases"]:
        canonical = case.get("canonical", {})
        lines.append(f"    {{ {c_string(case['name'])}, {c_item(case['have'])}, {c_item(case['sent'])}, "
                     f"{'true' if case['replaced'] else 'false'}, {c_string(case['kept']['updated'])}, "
                     f"{c_string(canonical.get('have', ''))}, {c_string(canonical.get('sent', ''))} }},")
    lines.append("};")
    lines.append("")
    lines.append("static const char* const static_route_files[] = {")
    for route in layout["routes"]:
        lines.append(f"    {c_string(route['file'])},")
    lines.append("};")
    lines.append("")
    lines.append("static const path_vector static_paths[] = {")
    for path in layout["paths"]:
        lines.append(f"    {{ {c_string(path['path'])}, {len(path['path'].encode('utf-8'))}U, "
                     f"{'true' if path['accepted'] else 'false'}, \"\" }},")
    lines.append("};")
    lines.append("")

    # Encrypted saves: hex throughout; an archive of a size given has byte i = i % 251
    primitives = saves["primitives"]
    hkdf = primitives["hkdf_sha256"][0]
    hchacha = primitives["hchacha20"][0]
    lines.append(f"static const char* const hkdf_ikm = {c_string(hkdf['ikm'])};")
    lines.append(f"static const char* const hkdf_salt = {c_string(hkdf['salt'])};")
    lines.append(f"static const char* const hkdf_info = {c_string(hkdf['info'])};")
    lines.append(f"static const char* const hkdf_okm = {c_string(hkdf['okm'])};")
    lines.append(f"static const char* const hchacha_key = {c_string(hchacha['key'])};")
    lines.append(f"static const char* const hchacha_nonce = {c_string(hchacha['nonce'])};")
    lines.append(f"static const char* const hchacha_subkey = {c_string(hchacha['subkey'])};")
    lines.append("typedef struct xchacha_case")
    lines.append("{")
    lines.append("    const char* key;")
    lines.append("    const char* nonce;")
    lines.append("    const char* aad;")
    lines.append("    const char* plaintext;")
    lines.append("    const char* sealed;")
    lines.append("} xchacha_case;")
    lines.append("static const xchacha_case xchacha_cases[] = {")
    for case in primitives["xchacha20poly1305"]:
        lines.append(f"    {{ {c_string(case['key'])}, {c_string(case['nonce'])}, {c_string(case['aad'])}, "
                     f"{c_string(case['plaintext'])}, {c_string(case['sealed'])} }},")
    lines.append("};")
    lines.append("typedef struct save_key_case")
    lines.append("{")
    lines.append("    const char* save_key;")
    lines.append("    const char* key_id;")
    lines.append("    const char* phrase;")
    lines.append("    const char* qr;")
    lines.append("} save_key_case;")
    lines.append("static const save_key_case save_key_cases[] = {")
    for key in saves["keys"]:
        lines.append(f"    {{ {c_string(key['save_key'])}, {c_string(key['key_id'])}, {c_string(key['phrase'])}, "
                     f"{c_string(key['qr'])} }},")
    lines.append("};")
    lines.append("typedef struct backup_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* save_key;")
    lines.append("    const char* file_key;")
    lines.append("    const char* wrap_nonce;")
    lines.append("    const char* archive; /* hex, or NULL: archive_size bytes, byte i = i % 251 */")
    lines.append("    size_t archive_size;")
    lines.append("    const char* header;")
    lines.append("    uint64_t size;")
    lines.append("    const char* sha256;")
    lines.append("    const char* encrypted; /* hex, or \"\" for a large one */")
    lines.append("} backup_case;")
    lines.append("static const backup_case backup_cases[] = {")
    for b in saves["backups"]:
        archive = b["archive"]
        if isinstance(archive, str):
            text, size = c_string(archive), len(archive) // 2
        else:
            text, size = "NULL", archive["size"]
        lines.append(f"    {{ {c_string(b['name'])}, {c_string(b['save_key'])}, {c_string(b['file_key'])}, "
                     f"{c_string(b['wrap_nonce'])}, {text}, {size}U, {c_string(b['header'])}, {b['size']}U, "
                     f"{c_string(b['sha256'])}, {c_string(b.get('encrypted', ''))} }},")
    lines.append("};")
    lines.append("typedef struct refused_backup")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* backup; /* a backup_case's name, or \"\" */")
    lines.append("    const char* operation;")
    lines.append("    const char* save_key;")
    lines.append("    const char* sha256;")
    lines.append("} refused_backup;")
    lines.append("static const refused_backup refused_backups[] = {")
    for r in saves["refused"]:
        lines.append(f"    {{ {c_string(r['name'])}, {c_string(r['backup'] or '')}, {c_string(r['operation'])}, "
                     f"{c_string(r['save_key'])}, {c_string(r['sha256'])} }},")
        assert r["opens"] is False
    lines.append("};")
    # An app's own backups (§ 9.5): the same, each under its homebrew's id
    app_backups = json.loads((vectors / "app-backups.json").read_text(encoding="utf-8"))
    lines.append("typedef struct app_backup_case")
    lines.append("{")
    lines.append("    const char* homebrew;")
    lines.append("    backup_case sealed; /* archive: the content */")
    lines.append("} app_backup_case;")
    lines.append("static const app_backup_case app_backup_cases[] = {")
    for b in app_backups["backups"]:
        content = b["content"]
        if isinstance(content, str):
            text, size = c_string(content), len(content) // 2
        else:
            text, size = "NULL", content["size"]
        lines.append(f"    {{ {c_string(b['homebrew'])}, {{ {c_string(b['name'])}, {c_string(b['save_key'])}, "
                     f"{c_string(b['file_key'])}, {c_string(b['wrap_nonce'])}, {text}, {size}U, "
                     f"{c_string(b['header'])}, {b['size']}U, {c_string(b['sha256'])}, "
                     f"{c_string(b.get('encrypted', ''))} }} }},")
    lines.append("};")
    lines.append("typedef struct refused_app_backup")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* save_key;")
    lines.append("    const char* homebrew;")
    lines.append("    const char* data;")
    lines.append("} refused_app_backup;")
    lines.append("static const refused_app_backup refused_app_backups[] = {")
    for r in app_backups["refused"]:
        lines.append(f"    {{ {c_string(r['name'])}, {c_string(r['save_key'])}, {c_string(r['homebrew'])}, "
                     f"{c_string(r['data'])} }},")
        assert r["opens"] is False
    lines.append("};")
    # A backup read in part: the chunks of the ranges given, and what the entry says its size is
    names = [b["name"] for b in app_backups["backups"]]
    lines.append("typedef struct partial_app_backup")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    size_t backup; /* in app_backup_cases */")
    lines.append("    uint64_t size;")
    lines.append("    bool opens;")
    lines.append("    size_t count;")
    lines.append("    struct")
    lines.append("    {")
    lines.append("        uint64_t index, first, last;")
    lines.append('        const char* sha256; /* "" where the case does not open */')
    lines.append("    } chunks[2];")
    lines.append("} partial_app_backup;")
    lines.append("static const partial_app_backup partial_app_backups[] = {")
    for p in app_backups["partial"]:
        chunks = ", ".join(
            f"{{ {index}U, {first}U, {last}U, {c_string(p.get('sha256', {}).get(index, ''))} }}"
            for index, (first, last) in p["ranges"].items())
        lines.append(f"    {{ {c_string(p['name'])}, {names.index(p['backup'])}, {p['size']}U, "
                     f"{'true' if p['opens'] else 'false'}, {len(p['ranges'])}, {{ {chunks} }} }},")
    lines.append("};")
    lines.append("typedef struct phrase_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* phrase;")
    lines.append("    bool accepted;")
    lines.append("} phrase_case;")
    lines.append("static const phrase_case phrase_cases[] = {")
    for ph in saves["phrases"]:
        lines.append(f"    {{ {c_string(ph['name'])}, {c_string(ph['phrase'])}, {'true' if ph['accepted'] else 'false'} }},")
    lines.append("};")
    lines.append("")
    # Draft 0.7: canonical JSON, and differential updates' chunk indexes
    canonical = json.loads((vectors / "canonical-json.json").read_text(encoding="utf-8"))
    chunks = json.loads((vectors / "chunks.json").read_text(encoding="utf-8"))
    lines.append("typedef struct canonical_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* json;")
    lines.append("    const char* canonical;")
    lines.append("    const char* sha256;")
    lines.append("} canonical_case;")
    lines.append("static const canonical_case canonical_cases[] = {")
    for case in canonical["cases"]:
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(case['json'])}, {c_string(case['canonical'])}, "
                     f"{c_string(case['sha256'])} }},")
    lines.append("};")
    lines.append("typedef struct chunk_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* seed; /* the file's bytes are SHA-256(seed, i on 8 bytes big-endian), cut to file_size; \"\" for an edit */")
    lines.append("    uint64_t file_size;")
    lines.append("    const char* file_sha256;")
    lines.append("    uint64_t chunker_size;")
    lines.append("    size_t chunk_count;")
    lines.append("    uint64_t index_size;")
    lines.append("    const char* index_sha256;")
    lines.append("    const char* index;")
    lines.append("} chunk_case;")
    lines.append("static const chunk_case chunk_cases[] = {")
    for case in chunks["cases"]:
        seed = case["file"].get("seed", "") if "size" in case["file"] else ""
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(seed)}, {case['file_size']}U, "
                     f"{c_string(case['file_sha256'])}, {case['chunker']['size']}U, {len(case['chunks'])}U, "
                     f"{case['index_size']}U, {c_string(case['index_sha256'])}, {c_string(case['index'])} }},")
    lines.append("};")
    lines.append("typedef struct refused_index")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* file_sha256;")
    lines.append("    uint64_t file_size;")
    lines.append("    uint64_t ref_size;")
    lines.append("    const char* ref_sha256;")
    lines.append("    const char* index;")
    lines.append("} refused_index;")
    lines.append("static const refused_index refused_indexes[] = {")
    for r in chunks["refused"]:
        assert r["usable"] is False
        lines.append(f"    {{ {c_string(r['name'])}, {c_string(r['file_sha256'])}, {r['file_size']}U, "
                     f"{r['chunks']['size']}U, {c_string(r['chunks']['sha256'])}, {c_string(r['index'])} }},")
    lines.append("};")
    update = chunks["update"]
    lines.append(f"static const uint64_t update_read = {update['read']}U;")
    lines.append("static const char* const update_ranges[] = {")
    for r in update["ranges"]:
        lines.append(f"    {c_string(r)},")
    lines.append("};")
    lines.append("")
    # Draft 0.9: an app's format, requires and includes (app-requires.json)
    requires = json.loads((vectors / "app-requires.json").read_text(encoding="utf-8"))

    def page(apps):
        """An apps page of the vector's apps, with the sha256 and file that the vectors leave out."""
        zero = "0" * 64
        items = [dict(app, sha256=zero, file="v1/blobs/sha256/" + zero) for app in apps]
        return json.dumps({"schema": 1, "items": items, "total": len(items), "next": None}, separators=(",", ":"))

    def words(values):
        return " ".join(values)

    lines.append("typedef struct install_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* app; /* an apps page of the one app */")
    lines.append("    const char* formats; /* words, space-separated */")
    lines.append("    const char* satisfies;")
    lines.append("    const char* installed; /* an apps page */")
    lines.append("    bool install;")
    lines.append("    size_t reasons;")
    lines.append("} install_case;")
    lines.append("static const install_case install_cases[] = {")
    for case in requires["install"]:
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(page([case['app']]))}, "
                     f"{c_string(words(case['formats']))}, {c_string(words(case['satisfies']))}, "
                     f"{c_string(page(case['installed']))}, {'true' if case['decision'] == 'install' else 'false'}, "
                     f"{case['reasons']}U }},")
    lines.append("};")
    lines.append("static const char* const variants_page = " + c_string(page(requires["variants"]["apps"])) + ";")
    lines.append("static const char* const variants_preferred = " + c_string(requires["variants"]["preferred"]) + ";")
    lines.append("static const char* const missing_library_page = " + c_string(page(requires["library"])) + ";")
    lines.append("typedef struct missing_vector")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* installed; /* \"app_id:version_code\" words */")
    lines.append("    const char* want; /* words */")
    lines.append("    bool has_formats;")
    lines.append("    const char* formats; /* words */")
    lines.append("    bool has_satisfies;")
    lines.append("    const char* satisfies;")
    lines.append("    const char* missing; /* the ids, as words */")
    lines.append("} missing_vector;")
    lines.append("static const missing_vector missing_vectors[] = {")
    for case in requires["missing"]:
        held = words(f"{i['app_id']}:{i['version_code']}" for i in case["installed"])
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(held)}, {c_string(words(case['want']))}, "
                     f"{'true' if 'formats' in case else 'false'}, {c_string(words(case.get('formats', [])))}, "
                     f"{'true' if 'satisfies' in case else 'false'}, {c_string(words(case.get('satisfies', [])))}, "
                     f"{c_string(words(case['missing']))} }},")
    lines.append("};")
    lines.append("")
    # Annex A.1: where a nup is written, and in which parts (nup-placement.json)
    nup = json.loads((vectors / "nup-placement.json").read_text(encoding="utf-8"))
    lines.append("typedef struct nup_file_vector")
    lines.append("{")
    lines.append("    const char* path;")
    lines.append("    uint64_t size;")
    lines.append("} nup_file_vector;")
    lines.append("typedef struct nup_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* title;")
    lines.append("    const char* app_id;")
    lines.append("    int64_t version_code;")
    lines.append("    uint64_t size;")
    lines.append("    bool fat32;")
    lines.append("    const nup_file_vector* files;")
    lines.append("    size_t file_count;")
    lines.append("} nup_case;")
    for n, case in enumerate(nup["cases"]):
        lines.append(f"static const nup_file_vector nup_files_{n}[] = {{")
        for f in case["files"]:
            lines.append(f"    {{ {c_string(f['path'])}, {int(f['size'])}ULL }},")
        lines.append("};")
    lines.append("static const nup_case nup_cases[] = {")
    for n, case in enumerate(nup["cases"]):
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(case['title'])}, {c_string(case['app_id'])}, "
                     f"{int(case['version_code'])}, {int(case['size'])}ULL, {'true' if case['fat32'] else 'false'}, "
                     f"nup_files_{n}, {len(case['files'])}U }},")
    lines.append("};")
    lines.append("")
    # Annex A.1: what is placed for a launcher, and where (launcher-placement.json)
    launcher = json.loads((vectors / "launcher-placement.json").read_text(encoding="utf-8"))
    lines.append("typedef struct launcher_eligibility")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* app; /* its document, the fields the vectors leave out filled in */")
    lines.append("    bool can_install;")
    lines.append("    bool place;")
    lines.append("} launcher_eligibility;")
    lines.append("static const launcher_eligibility launcher_eligibilities[] = {")
    filled = {"id": "a", "platform": "switch", "title_id": "t", "type": "game", "name": "x", "version_code": 0,
              "size": 1, "sha256": "0" * 64, "file": "v1/blobs/sha256/" + "0" * 64}
    for case in launcher["eligibility"]:
        one = {"schema": 1, "items": [{**filled, **case["app"]}], "total": 1, "next": None}
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(json.dumps(one))}, "
                     f"{'true' if case['can_install'] else 'false'}, {'true' if case['place'] else 'false'} }},")
    lines.append("};")
    lines.append("typedef struct launcher_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* folder; /* NULL: a nup's parts as a folder */")
    lines.append("    const char* title;")
    lines.append("    const char* app_id;")
    lines.append("    int64_t version_code;")
    lines.append("    const char* format;")
    lines.append("    uint64_t size;")
    lines.append("    bool fat32;")
    lines.append("    bool as_folder;")
    lines.append("    const nup_file_vector* files;")
    lines.append("    size_t file_count;")
    lines.append("} launcher_case;")
    placements = launcher["cases"] + launcher["nup_folder"]
    for n, case in enumerate(placements):
        lines.append(f"static const nup_file_vector launcher_files_{n}[] = {{")
        for f in case["files"]:
            lines.append(f"    {{ {c_string(f['path'])}, {int(f['size'])}ULL }},")
        lines.append("};")
    lines.append("static const launcher_case launcher_cases[] = {")
    for n, case in enumerate(placements):
        folder = c_string(case["folder"]) if "folder" in case else "NULL"
        lines.append(f"    {{ {c_string(case['name'])}, {folder}, {c_string(case['title'])}, "
                     f"{c_string(case['app_id'])}, {int(case['version_code'])}, {c_string(case.get('format', 'nup'))}, "
                     f"{int(case['size'])}ULL, {'true' if case['fat32'] else 'false'}, "
                     f"{'true' if case.get('as_folder', True) else 'false'}, launcher_files_{n}, {len(case['files'])}U }},")
    lines.append("};")
    lines.append("")
    # § 19.5, § 19.6: who a peer is, and the state of its connection (peer-pinning.json). The
    # fingerprints as 'a' and 'b', the vectors' two keys: the tests give keys of their own
    pinning = json.loads((vectors / "peer-pinning.json").read_text(encoding="utf-8"))
    keys = {None: "'\\0'", pinning["a"]: "'a'", pinning["b"]: "'b'"}
    states = {"known": "KNOWN", "first sight": "FIRST_SIGHT", "unpinnable": "UNPINNABLE", "changed": "CHANGED",
              "downgraded": "DOWNGRADED", "unprotected": "UNPROTECTED"}
    lines.append("typedef struct peer_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    bool has_uid;")
    lines.append("    bool pinned;")
    lines.append("    char pin; /* 'a', 'b'; 0 for a plain pin */")
    lines.append("    bool tls;")
    lines.append("    char announced;")
    lines.append("    char presented;")
    lines.append("    lantern_peer_state state;")
    lines.append("    bool asks;")
    lines.append("    size_t choice_count;")
    lines.append("} peer_case;")
    lines.append("static const peer_case peer_cases[] = {")
    for group in ("cases", "no_uid"):
        for case in pinning[group]:
            pin = case["pin"]
            lines.append(f"    {{ {c_string(case['name'])}, {'true' if group == 'cases' else 'false'}, "
                         f"{'false' if pin is None else 'true'}, {keys[(pin or {}).get('spki')]}, "
                         f"{'true' if case['tls'] else 'false'}, {keys[case['announced_spki']]}, "
                         f"{keys[case['presented_spki']]}, LANTERN_PEER_{states[case['state']]}, "
                         f"{'true' if case['asks'] else 'false'}, {len(case['choices'])}U }},")
    lines.append("};")
    lines.append("typedef struct identity_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* txt_uid; /* NULL: none */")
    lines.append("    const char* reply_uid;")
    lines.append("    const char* uid; /* \"\": none */")
    lines.append("} identity_case;")
    lines.append("static const identity_case identity_cases[] = {")
    for case in pinning["identity"]:
        txt, reply = (("NULL" if case[k] is None else c_string(case[k])) for k in ("txt_uid", "reply_uid"))
        lines.append(f"    {{ {c_string(case['name'])}, {txt}, {reply}, {c_string(case['uid'] or '')} }},")
    lines.append("};")
    lines.append("")
    # § 19.8: where a peer's address stands, and what a client does of a peer there (peer-links.json)
    links = json.loads((vectors / "peer-links.json").read_text(encoding="utf-8"))
    kinds = {None: "NONE", "loopback": "LOOPBACK", "private": "PRIVATE", "link": "LINK", "elsewhere": "ELSEWHERE"}
    over = {"states": "STATES", "refuse": "REFUSE"}
    lines.append("typedef struct peer_link_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* address;")
    lines.append("    lantern_peer_address kind;")
    lines.append("    bool plain_http;")
    lines.append("    lantern_peer_over_link over_plain_http;")
    lines.append("    lantern_peer_over_link over_https;")
    lines.append("} peer_link_case;")
    lines.append("static const peer_link_case peer_link_cases[] = {")
    for case in links["cases"]:
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(case['address'])}, "
                     f"LANTERN_PEER_ADDRESS_{kinds[case['kind']]}, {'true' if case['plain_http'] else 'false'}, "
                     f"LANTERN_PEER_OVER_LINK_{over[case['over_plain_http']]}, "
                     f"LANTERN_PEER_OVER_LINK_{over[case['over_https']]} }},")
    lines.append("};")
    lines.append("")
    # § 6.1, Annex A.1: the system version a package asks for (min-system.json)
    system = json.loads((vectors / "min-system.json").read_text(encoding="utf-8"))
    lines.append("typedef struct system_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* app; /* an apps page of the one app */")
    lines.append("    const char* device; /* NULL: unknown */")
    lines.append("    lantern_system_decision decision;")
    lines.append("    const char* says;")
    lines.append("} system_case;")
    lines.append("static const system_case system_cases[] = {")
    for case in system["cases"]:
        device = "NULL" if case["device"] is None else c_string(case["device"])
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(page([case['app']]))}, {device}, "
                     f"LANTERN_SYSTEM_{case['decision'].upper()}, {c_string(case['says'])} }},")
    lines.append("};")
    lines.append("typedef struct packing_case")
    lines.append("{")
    lines.append("    int64_t value;")
    lines.append("    const char* version; /* \"\": none */")
    lines.append("} packing_case;")
    lines.append("static const packing_case packing_cases[] = {")
    for case in system["packing"]:
        lines.append(f"    {{ {int(case['value'])}LL, {c_string(case['version'] or '')} }},")
    lines.append("};")
    lines.append("")
    # § 6.1, § 8.2, Annex A.1: the console a file is made for (consoles.json), in documents of the examples
    consoles = json.loads((vectors / "consoles.json").read_text(encoding="utf-8"))
    examples = Path(args.spec) / "examples" / "v1"
    brew = json.loads((examples / "homebrew.json").read_text(encoding="utf-8"))
    for key in ("packages", "console_packages"):
        brew.pop(key, None)

    def package(given):
        out = {k: v for k, v in brew["package"].items() if k != "consoles"}
        out.update({k: v for k, v in given.items() if k in ("sha256", "consoles")})
        return out

    def entry(given):
        out = dict(brew, package=package(given["package"]))
        if "console_packages" in given:
            out["console_packages"] = [package(p) for p in given["console_packages"]]
        return c_string(json.dumps(out, separators=(",", ":")))

    def check(value):
        return f"LANTERN_CONSOLE_{value.upper()}"

    def hex_of(text):
        return c_string(base64.b64decode(text).hex())

    lines.append("typedef struct program_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* head; /* hex */")
    lines.append("    const char* console; /* \"\": it states none */")
    lines.append("} program_case;")
    lines.append("static const program_case program_cases[] = {")
    for case in consoles["programs"]:
        lines.append(f"    {{ {c_string(case['name'])}, {hex_of(case['head'])}, {c_string(case['console'] or '')} }},")
    lines.append("};")
    lines.append("typedef struct console_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* entry; /* a homebrew of the one package */")
    lines.append("    const char* device; /* \"\": it cannot tell */")
    lines.append("    const char* file; /* what the file states; \"\": nothing */")
    lines.append("    lantern_console_check before;")
    lines.append("    lantern_console_check after;")
    lines.append("} console_case;")
    lines.append("static const console_case console_cases[] = {")
    for case in consoles["cases"]:
        lines.append(f"    {{ {c_string(case['name'])}, {entry(case)}, {c_string(case['device'] or '')}, "
                     f"{c_string(case['file'] or '')}, {check(case['before'])}, {check(case['after'])} }},")
    lines.append("};")
    lines.append("typedef struct pick_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* entry;")
    lines.append("    const char* device;")
    lines.append("    const char* takes; /* a package's sha256 */")
    lines.append("    lantern_console_check says;")
    lines.append("} pick_case;")
    lines.append("static const pick_case pick_cases[] = {")
    for case in consoles["picks"]:
        lines.append(f"    {{ {c_string(case['name'])}, {entry(case['entry'])}, {c_string(case['device'] or '')}, "
                     f"{c_string(case['takes'])}, {check(case['says'])} }},")
    lines.append("};")
    lines.append("")
    # § 4.2: a server's icon, checked before it is decoded (server-icon.json), in the example's handshake
    icons = json.loads((vectors / "server-icon.json").read_text(encoding="utf-8"))
    handshake = json.loads((examples / "handshake.json").read_text(encoding="utf-8"))
    problems = {None: "OK", "size": "SIZE", "sha256": "SHA256", "type": "TYPE", "animated": "ANIMATED",
                "dimensions": "DIMENSIONS"}
    lines.append("typedef struct icon_case")
    lines.append("{")
    lines.append("    const char* name;")
    lines.append("    const char* handshake; /* whose about.icon it is */")
    lines.append("    const char* data; /* hex */")
    lines.append("    lantern_icon_problem problem;")
    lines.append("} icon_case;")
    lines.append("static const icon_case icon_cases[] = {")
    for case in icons["cases"]:
        icon = dict(case["icon"], url=f"/api/lantern/v1/about/{case['icon']['sha256']}")
        document = dict(handshake, about={"icon": icon})
        lines.append(f"    {{ {c_string(case['name'])}, {c_string(json.dumps(document, separators=(',', ':')))}, "
                     f"{hex_of(case['data'])}, LANTERN_ICON_{problems[case['problem']]} }},")
    lines.append("};")
    lines.append("")
    messages(lines, json.loads((vectors / "messages.json").read_text(encoding="utf-8")), problems)
    telemetry(lines, json.loads((vectors / "telemetry.json").read_text(encoding="utf-8")))
    groups(lines, vectors)
    transfers(lines, json.loads((vectors / "transfers.json").read_text(encoding="utf-8")))
    lines.append("#endif")
    lines.append("")
    Path(args.out).write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
