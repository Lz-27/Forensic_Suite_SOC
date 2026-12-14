"""F3-07: parser EVTX (mapeo XML y detección)."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from forensic_core.ingestion.parsers.evtx import (
    EvtxError,
    EvtxParser,
    event_from_evtx_xml,
)
from forensic_core.ports.parsing import ParseContext

pytestmark = pytest.mark.unit

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"

SECURITY_XML = f"""<Event xmlns="{_NS}">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{{54849625-5478-4994-A5BA-3E3B0328C30D}}"/>
    <EventID>4625</EventID>
    <Version>0</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8010000000000000</Keywords>
    <TimeCreated SystemTime="2026-01-01T10:00:00.1234567Z"/>
    <EventRecordID>98765</EventRecordID>
    <Correlation/>
    <Channel>Security</Channel>
    <Computer>dc01.corp.local</Computer>
    <Security/>
  </System>
  <EventData>
    <Data Name="TargetUserName">admin</Data>
    <Data Name="TargetDomainName">CORP</Data>
    <Data Name="IpAddress">10.0.0.9</Data>
    <Data Name="IpPort">51234</Data>
    <Data Name="Status">0xc000006d</Data>
    <Data Name="FailureReason">%%2313</Data>
  </EventData>
</Event>
"""

SYSTEM_XML = f"""<Event xmlns="{_NS}">
  <System>
    <Provider Name="Service Control Manager"/>
    <EventID>7036</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime="2026-01-01T11:00:00Z"/>
    <EventRecordID>1</EventRecordID>
    <Channel>System</Channel>
    <Computer>web01</Computer>
  </System>
  <EventData>
    <Data Name="param1">Windows Update</Data>
    <Data Name="param2">running</Data>
    <Data>sin nombre</Data>
  </EventData>
</Event>
"""


def test_security_event_mapping() -> None:
    event = event_from_evtx_xml(SECURITY_XML)

    assert event.parser == "evtx"
    assert event.source_type == "windows_event"
    assert event.ts_raw == "2026-01-01T10:00:00.1234567Z"
    assert event.host == "dc01.corp.local"
    assert event.user_name == "admin"
    assert event.src_ip == "10.0.0.9"
    assert event.severity == "info"
    assert event.outcome == "failure"
    assert event.fields["event_id"] == "4625"
    assert event.fields["channel"] == "Security"
    assert event.fields["provider"] == "Microsoft-Windows-Security-Auditing"
    assert event.fields["record_id"] == "98765"
    assert event.fields["event_data"]["TargetDomainName"] == "CORP"
    assert "EventID=4625" in event.message
    assert "TargetUserName=admin" in event.message


def test_event_data_without_name_uses_param_index() -> None:
    event = event_from_evtx_xml(SYSTEM_XML)

    assert event.fields["event_data"]["param1"] == "Windows Update"
    assert event.fields["event_data"]["param3"] == "sin nombre"
    assert event.severity == "info"
    assert event.host == "web01"


def test_userdata_is_extracted() -> None:
    xml = f"""<Event xmlns="{_NS}">
      <System><EventID>1000</EventID><Level>2</Level><Channel>Application</Channel>
      <Computer>app01</Computer></System>
      <UserData><AppCrash><AppName>calc.exe</AppName></AppCrash></UserData>
    </Event>"""

    event = event_from_evtx_xml(xml)

    assert event.fields["event_data"]["AppName"] == "calc.exe"
    assert event.severity == "high"


def test_minimal_event() -> None:
    xml = f'<Event xmlns="{_NS}"><System><EventID>1</EventID></System></Event>'

    event = event_from_evtx_xml(xml)

    assert event.ts_raw is None
    assert event.host is None
    assert event.severity == "info"
    assert event.message


def test_invalid_xml_raises() -> None:
    with pytest.raises(EvtxError):
        event_from_evtx_xml("<Event>")


def test_sniff() -> None:
    parser = EvtxParser()

    assert parser.sniff(b"ElfFile\x00resto", Path("x")) == 0.99
    assert parser.sniff(b"otra cosa", Path("Security.evtx")) == 0.9
    assert parser.sniff(b"otra cosa", Path("x.log")) == 0.0


def test_limits_validation() -> None:
    with pytest.raises(ValueError):
        EvtxParser(max_records=0)
    with pytest.raises(ValueError):
        EvtxParser(max_bytes=0)


def test_parse_invalid_evtx_raises() -> None:
    parser = EvtxParser()

    with pytest.raises(EvtxError):
        list(parser.parse(io.BytesIO(b"no es un evtx"), ParseContext(case_id=1, batch_id=1)))
