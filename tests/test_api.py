"""Flask REST, PCAP upload, containment, and SocketIO integration tests."""

from __future__ import annotations

import io

from app import create_app
from core.capture import build_sample_pcap_bytes


def test_rest_endpoints_and_sim_lifecycle():
    app, socketio, runtime = create_app(testing=True)
    client = app.test_client()

    # Dashboard template renders cleanly
    res = client.get("/")
    assert res.status_code == 200
    assert b"Spectral NetGuard" in res.data

    # Status endpoint
    status = client.get("/api/status")
    assert status.status_code == 200
    assert status.get_json()["mode"] == "sim"

    # Start simulator combined scenario
    start_res = client.post("/api/sim/start", json={"scenario": "combined", "prewarm_sec": 30.0})
    assert start_res.status_code == 200
    payload = start_res.get_json()
    assert payload["sim"]["running"] is True
    assert payload["frame"]["kpis"]["total_packets"] > 50

    # Trigger manual C2 shift
    shift_res = client.post("/api/sim/shift", json={})
    assert shift_res.status_code == 200
    assert shift_res.get_json()["shift"]["shifted"] is True

    # Update DSP config
    dsp_res = client.post(
        "/api/dsp/config",
        json={"spectrum_method": "lomb_scargle", "filter_type": "bandpass", "low_cut": 0.1, "high_cut": 1.2, "order": 4},
    )
    assert dsp_res.status_code == 200
    assert dsp_res.get_json()["dsp_config"]["spectrum_method"] == "lomb_scargle"
    assert dsp_res.get_json()["dsp_config"]["filter_type"] == "bandpass"

    # Flows & telemetry endpoints
    flows_res = client.get("/api/flows")
    assert flows_res.status_code == 200
    assert flows_res.get_json()["count"] >= 3

    tel_res = client.get("/api/telemetry")
    assert tel_res.status_code == 200
    assert "analysis" in tel_res.get_json()

    # Stop simulator cleanly
    stop_res = client.post("/api/sim/stop")
    assert stop_res.status_code == 200
    assert stop_res.get_json()["sim"]["running"] is False

    # SocketIO handshake test client
    sio_client = socketio.test_client(app)
    assert sio_client.is_connected()
    received = sio_client.get_received()
    assert any(evt["name"] == "telemetry_frame" for evt in received)
    sio_client.disconnect()

    runtime.shutdown()


def test_pcap_upload_demo_and_containment_api():
    app, _socketio, runtime = create_app(testing=True)
    client = app.test_client()

    # Load built-in demo PCAP
    demo_res = client.post("/api/pcap/demo")
    assert demo_res.status_code == 200
    demo_json = demo_res.get_json()
    assert demo_json["pcap"]["loaded"] is True
    assert demo_json["pcap"]["packet_count"] > 100

    # Seek & speed controls
    seek_res = client.post("/api/pcap/control", json={"action": "seek", "value": 25.0})
    assert seek_res.status_code == 200
    assert abs(seek_res.get_json()["pcap"]["position_sec"] - 25.0) < 0.2

    spd_res = client.post("/api/pcap/control", json={"action": "speed", "value": 2})
    assert spd_res.status_code == 200
    assert spd_res.get_json()["pcap"]["speed"] == 2.0

    # Upload real binary PCAP bytes
    raw_pcap = build_sample_pcap_bytes(duration_sec=40.0, seed=7)
    upload_res = client.post(
        "/api/pcap/upload",
        data={"file": (io.BytesIO(raw_pcap), "unit_test.pcap")},
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 200
    assert upload_res.get_json()["pcap"]["filename"] == "unit_test.pcap"

    # Reject bad extension
    bad_res = client.post(
        "/api/pcap/upload",
        data={"file": (io.BytesIO(b"hello"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert bad_res.status_code == 400

    # Containment whitelist rejects loopback
    reject_res = client.post("/api/containment/block", json={"ip": "127.0.0.1", "reason": "test"})
    assert reject_res.status_code == 403

    # Containment blocks and unblocks attacker IP in dry-run
    blk_res = client.post("/api/containment/block", json={"ip": "198.51.100.77", "reason": "flood"})
    assert blk_res.status_code == 200
    assert blk_res.get_json()["result"]["ip"] == "198.51.100.77"

    unb_res = client.post("/api/containment/unblock", json={"ip": "198.51.100.77"})
    assert unb_res.status_code == 200
    assert unb_res.get_json()["result"]["unblocked"] is True

    runtime.shutdown()
