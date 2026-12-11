"""Read local Windows Event Log channels through the read-only Win32 API."""

import asyncio
import ctypes
import hashlib
import logging
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass

from tde.collect import Checkpoint, Collected, Pipeline
from tde.config import WindowsEvents

LOG = logging.getLogger(__name__)
READ_BATCH = 96
CHANNEL_PATH = 0x1
FORWARD = 0x100
REVERSE = 0x200
NO_MORE_ITEMS = 259
INSUFFICIENT_BUFFER = 122


@dataclass(frozen=True)
class Record:
    number: int
    xml: str | None
    marker: str


class WindowsEventLog:
    """Winevt handles are opened, consumed and closed on the calling thread."""

    def __init__(self, max_record_bytes: int) -> None:
        self.max_xml_bytes = (max_record_bytes + 1) * 2
        self.api = ctypes.WinDLL("wevtapi", use_last_error=True)
        handle, dword = wintypes.HANDLE, wintypes.DWORD
        dword_pointer = ctypes.POINTER(dword)
        string = wintypes.LPCWSTR
        signatures = {
            "EvtQuery": ([handle, string, string, dword], handle),
            "EvtNext": ([handle, dword, ctypes.POINTER(handle), dword, dword, dword_pointer], wintypes.BOOL),
            "EvtRender": ([handle, handle, dword, dword, ctypes.c_void_p, dword_pointer, dword_pointer], wintypes.BOOL),
            "EvtCreateRenderContext": ([dword, ctypes.POINTER(string), dword], handle),
            "EvtClose": ([handle], wintypes.BOOL),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.api, name)
            function.argtypes, function.restype = arguments, result

    @contextmanager
    def owned(self, handle: int) -> Iterator[int]:
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield handle
        finally:
            self.api.EvtClose(handle)

    def render(self, event: int, context: int | None, flags: int, limit: int) -> bytes | None:
        needed, properties = wintypes.DWORD(), wintypes.DWORD()
        result = self.api.EvtRender(context, event, flags, 0, None, ctypes.byref(needed), ctypes.byref(properties))
        if not result and ctypes.get_last_error() != INSUFFICIENT_BUFFER:
            raise ctypes.WinError(ctypes.get_last_error())
        if needed.value > limit:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not self.api.EvtRender(context, event, flags, len(buf), buf,
                                  ctypes.byref(needed), ctypes.byref(properties)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buf.raw[:needed.value]

    def records(self, channel: str, expression: str, limit: int, reverse: bool = False) -> list[Record]:
        flags = CHANNEL_PATH | (REVERSE if reverse else FORWARD)
        field = (wintypes.LPCWSTR * 1)("Event/System/EventRecordID")
        with self.owned(self.api.EvtQuery(None, channel, expression, flags)) as query:
            with self.owned(self.api.EvtCreateRenderContext(1, field, 0)) as context:
                handles = (wintypes.HANDLE * limit)()
                count = wintypes.DWORD()
                if not self.api.EvtNext(query, limit, handles, 1000, 0, ctypes.byref(count)):
                    error = ctypes.get_last_error()
                    if error != NO_MORE_ITEMS:
                        raise ctypes.WinError(error)
                records = []
                try:
                    for handle in handles[:count.value]:
                        metadata = self.render(handle, context, 0, 64)
                        if metadata is None or len(metadata) < 16:
                            raise ValueError("Windows event record ID is unavailable")
                        number, _, kind = struct.unpack_from("<QII", metadata)
                        if kind != 10:
                            raise ValueError("Windows event record ID is not a UInt64")
                        data = self.render(handle, None, 1, self.max_xml_bytes)
                        xml = data.decode("utf-16-le").removesuffix("\x00") if data is not None else None
                        marker = hashlib.sha256(data).hexdigest() if data is not None else "oversize"
                        records.append(Record(number, xml, marker))
                finally:
                    for handle in handles[:count.value]:
                        self.api.EvtClose(handle)
                return records


def read_batch(
    channel: str, saved: Checkpoint | None, history_hours: int, max_bytes: int,
) -> tuple[list[Record], Checkpoint | None, bool]:
    reader = WindowsEventLog(max_bytes)
    key = f"winevent:{channel}"
    newest = reader.records(channel, "*", 1, reverse=True)
    if not newest:
        return [], Checkpoint(key, "winevent"), bool(saved and saved.offset)
    head = newest[0]
    high_water = Checkpoint(key, "winevent", head.number, head.marker)
    if saved and saved.offset:
        anchor = reader.records(channel, f"*[System[EventRecordID={saved.offset}]]", 1)
        reset = head.number < saved.offset or (anchor and anchor[0].marker != saved.marker)
        if not reset:
            if head.number == saved.offset:
                return [], None, False
            records = reader.records(channel, f"*[System[EventRecordID>{saved.offset}]]", READ_BATCH)
            gap = bool(not anchor and records and records[0].number > saved.offset + 1)
            return records, None, gap
        return reader.records(channel, "*", READ_BATCH), None, True
    if saved:
        return reader.records(channel, "*", READ_BATCH), None, False
    if not history_hours:
        return [], high_water, False
    since = f"*[System[TimeCreated[timediff(@SystemTime) <= {history_hours * 3_600_000}]]]"
    records = reader.records(channel, since, READ_BATCH)
    return records, high_water if not records else None, False


def windows_issue(error: OSError) -> str:
    match getattr(error, "winerror", None):
        case 5:
            return "Access denied. Grant this account read access to the channel."
        case 15007:
            return "This event channel is unavailable."
        case _:
            return "The Windows Event Log query failed."


async def follow_channel(channel: str, settings: WindowsEvents, pipeline: Pipeline) -> None:
    source = f"winevent:{channel}"
    saved = await asyncio.to_thread(pipeline.checkpoint, source)
    while True:
        try:
            records, checkpoint, gap = await asyncio.to_thread(
                read_batch, channel, saved, settings.history_hours, pipeline.config.max_line_bytes,
            )
            issue = ("The log was reset or records aged out. Reading available records." if gap
                     else None)
            pipeline.record_source_issue(source, issue)
            if checkpoint and checkpoint != saved:
                await pipeline.submit(Collected(None, "winevent", checkpoint))
                saved = checkpoint
            for record in records:
                saved = Checkpoint(source, "winevent", record.number, record.marker)
                await pipeline.submit(Collected(
                    record.xml, "winevent", saved,
                    error="Windows event XML exceeded the record size limit" if record.xml is None else None,
                ))
            if len(records) == READ_BATCH:
                await asyncio.sleep(0)
                continue
        except (OSError, ValueError) as exc:
            issue = windows_issue(exc) if isinstance(exc, OSError) else "Windows event metadata is invalid."
            if pipeline.source_issues.get(source) != issue:
                LOG.warning("winevent_read_failed", extra={"path": channel, "reason": issue})
            pipeline.record_source_issue(source, issue)
        await asyncio.sleep(settings.poll_seconds)
