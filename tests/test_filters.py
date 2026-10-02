import pytest
from packetpilot.models import PacketInfo, FilterSpec
from packetpilot.filters import matches


def mk(**kw):
    base = dict(
        timestamp=0.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        src_port=1234,
        dst_port=80,
        size=60,
    )
    base.update(kw)
    return PacketInfo(**base)


@pytest.mark.parametrize("spec,expected", [
    (FilterSpec(), True),
    (FilterSpec(protocol="TCP"), True),
    (FilterSpec(protocol="UDP"), False),
    (FilterSpec(ip="10.0.0.2"), True),
    (FilterSpec(ip="9.9.9.9"), False),
    (FilterSpec(port=80), True),
    (FilterSpec(port=443), False),
    (FilterSpec(protocol="TCP", ip="10.0.0.1", port=1234), True),
])
def test_matches(spec, expected):
    assert matches(mk(), spec) is expected


def test_udp_filter_includes_dns():
    assert matches(mk(protocol="DNS"), FilterSpec(protocol="UDP"))