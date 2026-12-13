import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


@pytest.mark.parametrize(
    "endpoint,expected",
    [
        ("a.example.com:443", ("a.example.com", 443)),
        ("a.example.com:8443", ("a.example.com", 8443)),
        ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
        ("onlyhost", ("onlyhost", 443)),
    ],
)
def test_split_host_port(endpoint, expected):
    assert vpngate.split_host_port(endpoint) == expected


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("b-alias.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=99, score=9),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    # 完美版默认只留住宅：机房节点即使延迟更低也不会进入订阅
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1, edge_per_node=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config(
        edge_per_node=1, allowed_countries=(), residential_only=False, max_latency_ms=0
    )
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_multi_edge_for_residential_and_fast():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "nodes": [
                    {"host": "res.opengw.net", "port": 443, "residential": "residential", "latency_ms": 2000},
                    {"host": "fast-dc.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 200},
                    {"host": "slow-dc.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 2000},
                ],
            }
        }
    }
    cfg = make_config(
        edge_per_node=2, fast_latency_ms=1500, residential_only=False, max_latency_ms=0
    )
    edges = ["e1.example.com:443", "e2.example.com:8443", "e3.example.com:443"]
    lines = vpngate.build_nodes_text(data, edges, cfg).strip().splitlines()
    assert len(lines) == 5
    assert lines[0].startswith("e1.example.com:443#日本-住宅-01-线1$sstp://vpn:vpn@res.opengw.net:443")
    assert lines[1].startswith("e2.example.com:8443#日本-住宅-01-线2$sstp://vpn:vpn@res.opengw.net:443")
    assert lines[2].startswith("e3.example.com:443#日本-机房-01-线1$sstp://vpn:vpn@fast-dc.opengw.net:443")
    assert lines[3].startswith("e1.example.com:443#日本-机房-01-线2$sstp://vpn:vpn@fast-dc.opengw.net:443")
    assert lines[4].startswith("e2.example.com:8443#日本-机房-02$sstp://vpn:vpn@slow-dc.opengw.net:443")


def test_check_one_retries_and_recovers(monkeypatch):
    calls = {"count": 0}
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")

    def fake_once(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"success": False, "error": "timeout"}
        return {"success": True, "latency_ms": 80}

    monkeypatch.setattr(vpngate, "_check_once", fake_once)
    res = vpngate.check_one(node, None, "https://w.example/check?sstp=vpn:vpn@", 5.0, retries=1, retry_delay=0.0)
    assert res["success"] is True
    assert calls["count"] == 2


def test_probe_edge_hosts_sorts_and_interleaves(monkeypatch):
    mapping = {
        "slow.443:443": ("slow.443:443", 443, True, 300),
        "fast.443:443": ("fast.443:443", 443, True, 40),
        "dead.443:443": ("dead.443:443", 443, False, None),
        "fast.8443:8443": ("fast.8443:8443", 8443, True, 50),
        "slow.8443:8443": ("slow.8443:8443", 8443, True, 200),
    }
    monkeypatch.setattr(vpngate, "probe_one_edge", lambda ep, timeout: mapping[ep])
    result = vpngate.probe_edge_hosts(list(mapping.keys()), 2.0)
    assert result == ["fast.443:443", "fast.8443:8443", "slow.443:443", "slow.8443:8443"]


def test_probe_one_edge_validates_cf_trace_and_rejects_403(monkeypatch):
    class FakeSock:
        def __init__(self, payload: bytes):
            self._payload = payload
            self._sent = b""
            self._done = False

        def settimeout(self, _):
            pass

        def sendall(self, data: bytes):
            self._sent += data

        def recv(self, _):
            if self._done:
                return b""
            self._done = True
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    sent_hosts = []

    def make_conn(payload: bytes):
        def _conn(addr, timeout=None):
            sock = FakeSock(payload)
            orig_sendall = sock.sendall

            def capture(data: bytes):
                orig_sendall(data)
                sent_hosts.append((addr, data.decode("ascii", "ignore")))

            sock.sendall = capture
            return sock

        return _conn

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 200 OK\r\nserver: cloudflare\r\n\r\nh=1\ncolo=NRT\n"))
    ep, port, ok, ms = vpngate.probe_one_edge("104.16.132.229:80", 2.0)
    assert ok is True and port == 80 and ms is not None
    assert "Host: cloudflare.com" in sent_hosts[-1][1]

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 403 Forbidden\r\nserver: cloudflare\r\ncf-ray: abc\r\n\r\nblocked"))
    _, _, ok_403, _ = vpngate.probe_one_edge("blocked.example.com:80", 2.0)
    assert ok_403 is False
    assert "Host: blocked.example.com" in sent_hosts[-1][1]


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    # 完美版过滤后只发布住宅节点；检测成功与被过滤数量单独统计
    assert data["stats"]["success"] == 1
    assert data["stats"]["detected_success"] == 2
    assert data["stats"]["filtered_out"] == 1
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 1
    assert group["residential"] == 1
    assert group["datacenter"] == 0
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


# ---------------------------------------------------------------------------
# 完美版过滤：国家 / 住宅 / 风险 / 延迟 / 每国上限
# ---------------------------------------------------------------------------
def make_result(host="a.opengw.net", **overrides):
    result = {
        "host": host,
        "port": 443,
        "success": True,
        "country": "Japan",
        "country_code": "JP",
        "residential": "residential",
        "latency_ms": 120,
        "worker_error": False,
        "exit": {
            "ip": "198.51.100.7",
            "country": "Japan",
            "country_code": "JP",
            "is_datacenter": False,
            "is_proxy": False,
            "is_vpn": False,
        },
    }
    result.update(overrides)
    return result


def test_perfect_filter_uses_exit_country_over_node_country():
    cfg = make_config()
    # 节点自称 JP，但实际出口在 DE -> 过滤
    exit_de = make_result(exit={"country_code": "DE", "is_datacenter": False})
    assert vpngate.is_eligible_node(exit_de, cfg) is False
    # 节点自称 DE，但实际出口在 JP -> 保留
    exit_jp = make_result(country="Germany", country_code="DE")
    assert vpngate.is_eligible_node(exit_jp, cfg) is True
    # 嵌套 location.country_code 与英文国家名也要能识别
    nested = make_result(
        country_code="DE",
        exit={"location": {"country_code": "kr", "city": "Seoul"}, "is_datacenter": False},
    )
    assert vpngate.exit_country_code(nested) == "KR"
    assert vpngate.is_eligible_node(nested, cfg) is True
    by_name = make_result(country_code="", exit={"country": "Singapore", "is_datacenter": False})
    assert vpngate.exit_country_code(by_name) == "SG"
    # exit 缺失国家时回退节点 country_code
    fallback = make_result(exit={"is_datacenter": False})
    assert vpngate.is_eligible_node(fallback, cfg) is True


def test_perfect_filter_residential_only():
    cfg = make_config()
    assert vpngate.is_eligible_node(make_result(), cfg) is True
    assert vpngate.is_eligible_node(make_result(residential="datacenter"), cfg) is False
    assert vpngate.is_eligible_node(make_result(residential="unknown"), cfg) is False
    # MAX_DATACENTER_PER_COUNTRY=0 表示不限，不能当作清零手段
    cfg_zero = make_config(max_datacenter_per_country=0)
    assert vpngate.is_eligible_node(make_result(residential="datacenter"), cfg_zero) is False


@pytest.mark.parametrize(
    "exit_info",
    [
        {"country_code": "JP", "is_datacenter": True},
        {"country_code": "JP", "is_datacenter": False, "is_proxy": True},
        {"country_code": "JP", "is_datacenter": False, "is_vpn": True},
        {"country_code": "JP", "isDatacenter": False, "isProxy": True},
        {"country_code": "JP", "is_datacenter": False, "isVPN": "true"},
        {"country_code": "JP", "is_datacenter": False, "security": {"is_proxy": 1}},
        {"country_code": "JP", "is_datacenter": False, "risk": "high"},
        {"country_code": "JP", "is_datacenter": False, "risk": {"level": "high"}},
    ],
)
def test_perfect_filter_high_risk_exit(exit_info):
    cfg = make_config()
    assert vpngate.is_eligible_node(make_result(exit=exit_info), cfg) is False


def test_perfect_filter_latency_limit_and_missing():
    cfg = make_config()
    assert cfg.max_latency_ms == 1000
    assert vpngate.is_eligible_node(make_result(latency_ms=1000), cfg) is True
    assert vpngate.is_eligible_node(make_result(latency_ms=1001), cfg) is False
    assert vpngate.is_eligible_node(make_result(latency_ms=None), cfg) is False
    assert vpngate.is_eligible_node(make_result(latency_ms="bad"), cfg) is False
    # 显式关闭延迟限制时缺失延迟不再过滤
    cfg_off = make_config(max_latency_ms=0)
    assert vpngate.is_eligible_node(make_result(latency_ms=None), cfg_off) is True


def test_perfect_filter_per_country_cap_and_latency_order():
    cfg = make_config(edge_per_node=1)
    assert cfg.max_residential_per_country == 20
    assert cfg.edge_per_node == 1
    nodes = [
        make_result(host=f"n{i:02d}.opengw.net", latency_ms=900 - i * 10) for i in range(25)
    ]
    data = vpngate.build_outputs(
        results=nodes,
        raw_count=25,
        sstp_count=25,
        source="test",
        worker_host="worker.example.com",
        duration_s=1.0,
        timed_out=0,
        cfg=cfg,
    )
    lines = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg).strip().splitlines()
    assert len(lines) == 20
    # 延迟最低的 n24 排第一，延迟最高的 5 个被上限截掉
    assert "n24.opengw.net" in lines[0]
    assert all("n00.opengw.net" not in line for line in lines)


def test_check_once_normalizes_nested_exit_and_risk_fields():
    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "success": True,
                "responseTime": 88,
                "colo": "NRT",
                "exit": {
                    "ip": "198.51.100.9",
                    "is_datacenter": False,
                    "isProxy": False,
                    "isVPN": True,
                    "asn": {"asn": 1234, "org": "NTT EAST"},
                    "location": {"country": "Japan", "country_code": "JP", "city": "Tokyo"},
                },
            }

    class FakeSession:
        def get(self, url, timeout=None):
            return FakeResponse()

    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    result = vpngate._check_once(
        node, FakeSession(), "https://w.example/check?sstp=vpn:vpn@", 5.0
    )
    assert result["success"] is True
    assert result["exit"]["country_code"] == "JP"
    assert result["exit"]["city"] == "Tokyo"
    assert result["exit"]["is_datacenter"] is False
    assert result["exit"]["is_proxy"] is False
    assert result["exit"]["is_vpn"] is True
    assert result["exit_country_code"] == "JP"
    # 住宅但 is_vpn 为真 -> 高风险过滤
    assert vpngate.is_eligible_node(result, make_config()) is False


def test_config_load_perfect_defaults(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://check.workers.dev/check?sstp=vpn:vpn@")
    for key in (
        "ALLOWED_COUNTRIES",
        "RESIDENTIAL_ONLY",
        "MAX_LATENCY_MS",
        "MIN_ELIGIBLE_NODES",
        "MAX_RESIDENTIAL_PER_COUNTRY",
        "EDGE_PER_NODE",
    ):
        monkeypatch.delenv(key, raising=False)
    cfg = vpngate.Config.load()
    assert cfg.allowed_countries == ("JP", "US", "SG", "HK", "KR", "VN", "TH")
    assert cfg.residential_only is True
    assert cfg.max_latency_ms == 1000
    assert cfg.min_eligible_nodes == 1
    assert cfg.max_residential_per_country == 20
    assert cfg.edge_per_node == 2

    monkeypatch.setenv("ALLOWED_COUNTRIES", "jp, us")
    assert vpngate.Config.load().allowed_countries == ("JP", "US")
    monkeypatch.setenv("ALLOWED_COUNTRIES", "*")
    assert vpngate.Config.load().allowed_countries == ()
