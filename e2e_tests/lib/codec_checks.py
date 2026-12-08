"""codec negotiation helpers: codecs groups of etc/db_map/load_codec_groups.json, SDP codecs checks"""

import sdp as sdplib

GROUP_DEFAULT = 1
GROUP_AMR = 2
GROUP_PCMA_PCMU = 3
GROUP_DYNAMIC = 4
GROUP_PTIME_30 = 5
GROUP_NO_PLUGIN = 6

PT_PCMU = 0
PT_PCMA = 8
PT_TE = 101  # telephone-event payload type of test agents

PCMU, PCMA, TE, CN = "pcmu/8000", "pcma/8000", "telephone-event/8000", "cn/8000"
CODEC_OF_PT = {PT_PCMU: PCMU, PT_PCMA: PCMA}


def groups(aleg, bleg, **fields):
    return {"aleg_codecs_group_id": aleg, "bleg_codecs_group_id": bleg, **fields}


def audio(msg):
    m = sdplib.audio(msg.sdp)
    assert m is not None, f"no audio in SDP:\n{msg.raw}"
    return m


def codecs(msg):
    """'encoding/rate' of the audio stream in m= line order"""
    m = audio(msg)
    return [m["rtpmap"].get(pt) for pt in m["fmts"]]


def payload_types(msg):
    """'encoding/rate' -> payload type"""
    return {enc: int(pt) for pt, enc in audio(msg)["rtpmap"].items()}


def first_pt(msg):
    """payload type of the first audio codec (not telephone-event/CN)"""
    return sdplib.first_audio_codec_pt(audio(msg))


def assert_media(src, dst, pt, received_pt):
    """RTP sent by src with pt reaches dst as received_pt"""
    dst.rtp.received.clear()
    src.rtp.send(pt, count=25)
    assert dst.rtp.wait(received_pt, packets=10), f"got RTP: {dict(dst.rtp.received)}"
