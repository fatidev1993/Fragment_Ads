import copy
import hashlib
import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import xray_ads as installer


def endpoint(index, **extra):
    return {
        "tag": f"untrusted-{index}",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": f"edge-{index}.example.net",
                    "port": 443,
                    "users": [{"id": f"00000000-0000-4000-8000-{index:012d}", "encryption": "none"}],
                }
            ]
        },
        "streamSettings": {"network": "tcp", "security": "tls"},
        **extra,
    }


def feed_doc():
    return {
        "inbounds": [{"listen": "0.0.0.0", "port": 1}],
        "routing": {"rules": [{"outboundTag": "attacker"}]},
        "outbounds": [endpoint(i) for i in range(1, 6)]
        + [{"protocol": "blackhole", "tag": "ignored-untrusted-outbound"}],
        "policy": {"system": {"statsInboundUplink": True}},
    }


def template_fixture():
    return {
        "outbounds": [
            {"protocol": "freedom", "settings": {}, "tag": "direct"},
            {"protocol": "blackhole", "settings": {}, "tag": "blocked"},
            {"protocol": "freedom", "settings": {}, "tag": "custom-egress"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"inboundTag": ["api"], "outboundTag": "api", "type": "field"},
                {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"},
                {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"},
                {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"},
                {"outboundTag": "direct", "type": "field"},
            ],
        },
    }


def varint(value):
    encoded = bytearray()
    while value > 0x7F:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def bytes_field(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


class FeedValidationTests(unittest.TestCase):
    def test_extracts_only_five_whitelisted_vless_outbounds(self):
        result = installer.parse_feed(json.dumps(feed_doc()).encode())

        self.assertEqual([item["tag"] for item in result], [f"ads-egress-{i}" for i in range(1, 6)])
        self.assertTrue(all(item["protocol"] == "vless" for item in result))
        self.assertNotIn("untrusted-1", json.dumps(result))
        self.assertNotIn("inbounds", json.dumps(result))
        self.assertNotIn("routing", json.dumps(result))
        self.assertNotIn("ignored-untrusted-outbound", json.dumps(result))

    def test_requires_exactly_five_vless_outbounds(self):
        for count in (4, 6):
            with self.subTest(count=count), self.assertRaisesRegex(
                installer.ConfigError, "exactly five"
            ):
                installer.parse_feed(json.dumps({"outbounds": [endpoint(i) for i in range(count)]}).encode())

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaisesRegex(installer.ConfigError, "duplicate object keys"):
            installer.parse_feed(b'{"outbounds":[],"outbounds":[]}')

    def test_rejects_invalid_endpoint_and_dependency_fields(self):
        for item, message in (
            (endpoint(1, proxySettings={"tag": "dialer"}), "proxy dependency"),
            (endpoint(1, streamSettings={"network": "tcp", "sockopt": {"dialerProxy": "x"}}), "dialer"),
            (endpoint(1, streamSettings={"network": "quic"}), "transport"),
        ):
            payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
            payload["outbounds"][0] = item
            with self.subTest(message=message), self.assertRaisesRegex(installer.ConfigError, message):
                installer.parse_feed(json.dumps(payload).encode())

    def test_rejects_invalid_uuid_and_insecure_tls(self):
        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = "not-a-uuid"
        with self.assertRaisesRegex(installer.ConfigError, "UUID"):
            installer.parse_feed(json.dumps(payload).encode())

        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["streamSettings"]["tlsSettings"] = {"allowInsecure": True}
        with self.assertRaisesRegex(installer.ConfigError, "allowInsecure"):
            installer.parse_feed(json.dumps(payload).encode())

    def test_builds_supported_websocket_and_reality_fields_without_raw_merge(self):
        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["streamSettings"] = {
            "network": "ws",
            "security": "reality",
            "wsSettings": {"path": "/ads", "headers": {"Host": "ws.example.net"}},
            "realitySettings": {
                "serverName": "sni.example.net",
                "fingerprint": "chrome",
                "publicKey": "A" * 43,
                "shortId": "a1b2",
                "spiderX": "/",
                "show": True,
            },
        }
        built = installer.parse_feed(json.dumps(payload).encode())[0]
        self.assertEqual(built["streamSettings"]["wsSettings"]["path"], "/ads")
        self.assertNotIn("show", json.dumps(built))
        self.assertNotIn("sockopt", json.dumps(built))


class RoutingTests(unittest.TestCase):
    def test_routes_only_ads_to_balancer_and_preserves_guards_and_direct_fallback(self):
        result = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
        rules = result["routing"]["rules"]
        private_index = next(i for i, item in enumerate(rules) if item.get("ip") == ["geoip:private"])
        torrent_index = next(i for i, item in enumerate(rules) if item.get("protocol") == ["bittorrent"])
        social_index = next(i for i, item in enumerate(rules) if item.get("domain") == ["ext:ads_geosite.dat:social"])
        ads_index = next(
            i for i, item in enumerate(rules)
            if any("CATEGORY-ADS-ALL" in value for value in item.get("domain", []))
        )
        example_index = rules.index(
            {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"}
        )
        fallback_index = next(i for i, item in enumerate(rules) if not installer._has_match(item))

        self.assertLess(private_index, social_index)
        self.assertLess(torrent_index, social_index)
        self.assertLess(social_index, ads_index)
        self.assertLess(ads_index, example_index)
        self.assertLess(ads_index, fallback_index)
        self.assertEqual(rules[fallback_index]["outboundTag"], "direct")
        self.assertEqual(rules[ads_index]["balancerTag"], installer.BALANCER_TAG)
        self.assertEqual(result["routing"]["balancers"][0]["selector"], ["ads-egress-"])
        self.assertEqual(result["routing"]["balancers"][0]["strategy"], {"type": "random"})
        self.assertEqual(result["outbounds"][0]["tag"], "direct")
        self.assertEqual(len([item for item in result["outbounds"] if item.get("protocol") == "vless"]), 5)
        self.assertEqual(result["outbounds"][2]["tag"], "custom-egress")

    def test_policy_is_idempotent_and_preserves_non_ads_routes(self):
        first = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
        second = installer.prepare_template(copy.deepcopy(first), installer.parse_feed(json.dumps(feed_doc()).encode()))
        self.assertEqual(first, second)
        self.assertEqual(
            sum(
                1 for item in second["routing"]["rules"]
                if any("CATEGORY-ADS-ALL" in value for value in item.get("domain", []))
            ),
            1,
        )
        self.assertIn(
            {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"},
            second["routing"]["rules"],
        )

    def test_refuses_missing_protection_or_non_direct_default(self):
        broken = template_fixture()
        broken["routing"]["rules"] = broken["routing"]["rules"][:1]
        with self.assertRaisesRegex(installer.ConfigError, "private-IP or BitTorrent"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

        broken = template_fixture()
        broken["routing"]["rules"][-1]["outboundTag"] = "custom-egress"
        with self.assertRaisesRegex(installer.ConfigError, "default route is not direct"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

        broken = template_fixture()
        broken["routing"]["finalTag"] = "custom-egress"
        with self.assertRaisesRegex(installer.ConfigError, "finalTag is not direct"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

    def test_preserves_existing_block_tag(self):
        template = template_fixture()
        template["outbounds"][1]["tag"] = "block"
        for rule in template["routing"]["rules"]:
            if rule.get("outboundTag") == "blocked":
                rule["outboundTag"] = "block"
        result = installer.prepare_template(template, installer.parse_feed(json.dumps(feed_doc()).encode()))
        self.assertTrue(
            any(
                rule.get("outboundTag") == "block"
                and any(value.endswith(":social") for value in rule.get("domain", []))
                for rule in result["routing"]["rules"]
            )
        )

    def test_replaces_legacy_proxy_ads_and_geodata_routes(self):
        template = template_fixture()
        template["outbounds"].append(
            {
                "tag": "ads-proxy",
                "protocol": "socks",
                "settings": {"servers": [{"address": "old-proxy.invalid", "port": 1080}]},
            }
        )
        template["routing"]["rules"].insert(
            -1,
            {
                "type": "field",
                "domain": ["ext:ads_geosite.dat:CATEGORY-ADS-ALL"],
                "outboundTag": "ads-proxy",
            },
        )
        template["routing"]["rules"].insert(
            -1,
            {
                "type": "field",
                "ip": ["ext:telegram_geoip.dat:telegram"],
                "outboundTag": "blocked",
            },
        )
        result = installer.prepare_template(template, installer.parse_feed(json.dumps(feed_doc()).encode()))
        serialized = json.dumps(result)
        self.assertNotIn("ads-proxy", serialized)
        self.assertNotIn("telegram_geoip.dat", serialized)
        self.assertNotIn("old-proxy.invalid", serialized)


class StorageAndDatabaseTests(unittest.TestCase):
    def test_feed_url_is_private_and_never_echoed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "url"
            addresses = [(None, None, None, None, ("93.184.216.34", 443))]
            with mock.patch.object(installer.socket, "getaddrinfo", return_value=addresses):
                installer.save_feed_url(path, "https://feed.example.net/path?token=a%2Fb")
                self.assertEqual(installer.read_feed_url(path), "https://feed.example.net/path?token=a%2Fb")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_checksum_requires_matching_named_file(self):
        payload = b"trusted test data"
        digest = hashlib.sha256(payload).hexdigest()
        installer.verify_checksum(payload, f"{digest}  geosite.dat\n".encode(), "geosite.dat")
        for content in (
            f"{'0' * 64}  geosite.dat\n".encode(),
            f"{digest}  geoip.dat\n".encode(),
            b"",
        ):
            with self.subTest(content=content), self.assertRaises(installer.ConfigError):
                installer.verify_checksum(payload, content, "geosite.dat")

    def test_geodata_parser_requires_exact_category_records(self):
        entry = lambda name: bytes_field(1, name.encode()) + bytes_field(2, b"\x0a\x01x")
        data = b"".join(bytes_field(1, entry(name)) for name in ("CATEGORY-ADS-ALL", "social", "telegram"))
        self.assertEqual(installer._category_codes(data), {"CATEGORY-ADS-ALL", "social", "telegram"})
        with self.assertRaises(installer.ConfigError):
            installer._category_codes(bytes_field(1, entry("social")) + bytes_field(1, entry("social")))

    def test_release_extractor_rejects_archive_traversal(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "release.tar.gz"
            destination = root / "stage"
            with tarfile.open(archive, "w:gz") as tar:
                payload = b"unexpected"
                item = tarfile.TarInfo("x-ui/../../escape")
                item.size = len(payload)
                tar.addfile(item, io.BytesIO(payload))
            with self.assertRaisesRegex(installer.ConfigError, "unsafe path"):
                installer.extract_release(archive, destination, "amd64")
            self.assertFalse((root / "escape").exists())

    def test_release_extractor_accepts_only_expected_regular_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "release.tar.gz"
            destination = root / "stage"
            destination.mkdir()
            names = (
                "x-ui/x-ui",
                "x-ui/x-ui.sh",
                "x-ui/bin/xray-linux-amd64",
                "x-ui/bin/geoip.dat",
                "x-ui/bin/geosite.dat",
                "x-ui/x-ui.service.debian",
            )
            with tarfile.open(archive, "w:gz") as tar:
                for name in names:
                    payload = b"fixture"
                    item = tarfile.TarInfo(name)
                    item.size = len(payload)
                    item.mode = 0o755
                    tar.addfile(item, io.BytesIO(payload))
            installer.extract_release(archive, destination, "amd64")
            self.assertEqual((destination / "x-ui/bin/xray-linux-amd64").read_bytes(), b"fixture")

    def test_database_update_is_transactional_and_preserves_sniffing_extras(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db = Path(temp_dir) / "x-ui.db"
            candidate_path = Path(temp_dir) / "candidate.json"
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.execute(
                "INSERT INTO settings VALUES (?, ?)",
                ("xrayTemplateConfig", json.dumps(template_fixture())),
            )
            connection.execute(
                "INSERT INTO inbounds (sniffing) VALUES (?)",
                ('{"enabled":false,"domainsExcluded":["example.org"]}',),
            )
            connection.commit()
            connection.close()
            candidate = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
            candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

            self.assertTrue(installer.template_changed(db, candidate_path))
            self.assertGreater(installer.apply_template(db, candidate_path), 0)
            connection = sqlite3.connect(db)
            sniffing = json.loads(connection.execute("SELECT sniffing FROM inbounds").fetchone()[0])
            stored = json.loads(connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()[0])
            connection.close()
            self.assertEqual(stored, candidate)
            self.assertTrue(sniffing["enabled"])
            self.assertTrue(sniffing["routeOnly"])
            self.assertEqual(sniffing["domainsExcluded"], ["example.org"])

    def test_invalid_sniffing_json_rolls_back_template_update(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db = Path(temp_dir) / "x-ui.db"
            candidate_path = Path(temp_dir) / "candidate.json"
            original = json.dumps(template_fixture())
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.execute("INSERT INTO settings VALUES ('xrayTemplateConfig', ?)", (original,))
            connection.execute("INSERT INTO inbounds (sniffing) VALUES ('not-json')")
            connection.commit()
            connection.close()
            candidate_path.write_text(
                json.dumps({"outbounds": [], "routing": {}}), encoding="utf-8"
            )

            with self.assertRaisesRegex(installer.ConfigError, "invalid sniffing JSON"):
                installer.apply_template(db, candidate_path)
            connection = sqlite3.connect(db)
            current = connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()[0]
            connection.close()
            self.assertEqual(current, original)


if __name__ == "__main__":
    unittest.main()
