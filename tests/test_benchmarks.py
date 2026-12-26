"""Unit and sanity tests for benchmarks/dsp_ablation.py and benchmarks/eval_pcap.py."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

from benchmarks.dsp_ablation import estimator_dsp_view
from benchmarks.eval_pcap import (
    compute_binary_metrics,
    label_flow,
    load_binetflow_labels,
    load_json_manifest,
    run_self_test,
)
from core.dsp_engine import DSPConfig, analyze_signal


def test_json_manifest_loading_and_matching(tmp_path: Path):
    manifest_path = tmp_path / "mta.json"
    manifest_path.write_text(
        json.dumps(
            {
                "name": "sample-mta",
                "infected_hosts": ["10.0.0.5"],
                "c2_ips": ["198.51.100.9"],
                "c2_endpoints": [{"dst_ip": "203.0.113.7", "dst_port": 8443, "protocol": "tcp"}],
                "malicious_flows": ["10.0.0.8->192.0.2.1:4444/TCP"],
                "attackers": ["192.0.2.99"],
                "benign_ignore_ips": ["10.0.0.1"],
            }
        ),
        encoding="utf-8",
    )
    spec = load_json_manifest(manifest_path)

    assert label_flow({"flow_id": "10.0.0.5->198.51.100.9:443/TCP", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.9", "dst_port": 443, "protocol": "TCP"}, spec) == "malicious"
    assert label_flow({"flow_id": "198.51.100.9->10.0.0.5:51234/TCP", "src_ip": "198.51.100.9", "dst_ip": "10.0.0.5", "dst_port": 51234, "protocol": "TCP"}, spec) == "malicious"
    assert label_flow({"flow_id": "10.0.0.20->203.0.113.7:8443/TCP", "src_ip": "10.0.0.20", "dst_ip": "203.0.113.7", "dst_port": 8443, "protocol": "TCP"}, spec) == "malicious"
    assert label_flow({"flow_id": "10.0.0.8->192.0.2.1:4444/TCP", "src_ip": "10.0.0.8", "dst_ip": "192.0.2.1", "dst_port": 4444, "protocol": "TCP"}, spec) == "malicious"
    assert label_flow({"flow_id": "192.0.2.99->10.0.0.10:80/TCP", "src_ip": "192.0.2.99", "dst_ip": "10.0.0.10", "dst_port": 80, "protocol": "TCP"}, spec) == "malicious"
    assert label_flow({"flow_id": "10.0.0.1->8.8.8.8:53/UDP", "src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "UDP"}, spec) == "background"
    assert label_flow({"flow_id": "10.0.0.12->93.184.216.34:443/TCP", "src_ip": "10.0.0.12", "dst_ip": "93.184.216.34", "dst_port": 443, "protocol": "TCP"}, spec) == "normal"


def test_binetflow_parsing_and_priority(tmp_path: Path):
    bnet = tmp_path / "ctu13.binetflow"
    bnet.write_text(
        "\n".join(
            [
                "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label",
                "2011/08/10 09:46:59.607825,1.0,tcp,147.32.84.165,1025,->,198.51.100.10,80,S_RA,0,0,10,600,300,flow=Background-TCP",
                "2011/08/10 09:47:01.000000,1.0,tcp,147.32.84.165,1025,->,198.51.100.10,80,PA_PA,0,0,10,600,300,flow=From-Botnet-V42-C&C",
                "2011/08/10 09:47:02.000000,2.0,udp,147.32.84.170,51234,->,8.8.8.8,53,INT,0,0,4,320,160,flow=To-Normal-DNS",
                "2011/08/10 09:47:03.000000,2.0,tcp,147.32.84.171,52000,->,192.0.2.5,0x01bb,CON,0,0,8,900,400,flow=Background-Established",
            ]
        ),
        encoding="utf-8",
    )
    spec = load_binetflow_labels(bnet)
    assert spec["flow_labels"]["147.32.84.165->198.51.100.10:80/TCP"] == "malicious"
    assert spec["flow_labels"]["147.32.84.170->8.8.8.8:53/UDP"] == "normal"
    assert spec["flow_labels"]["147.32.84.171->192.0.2.5:443/TCP"] == "background"


def test_compute_binary_metrics_and_zero_division():
    records = [
        {"ground_truth": "malicious", "p_score": 80.0, "is_syn_flood": False},
        {"ground_truth": "malicious", "p_score": 40.0, "is_syn_flood": True},
        {"ground_truth": "malicious", "p_score": 30.0, "is_syn_flood": False},
        {"ground_truth": "normal", "p_score": 72.0, "is_syn_flood": False},
        {"ground_truth": "normal", "p_score": 15.0, "is_syn_flood": False},
        {"ground_truth": "background", "p_score": 90.0, "is_syn_flood": False},
        {"ground_truth": "unlabeled", "p_score": 95.0, "is_syn_flood": False},
    ]
    m_primary = compute_binary_metrics(records, threshold=68.0, include_background_as_normal=False)
    assert (m_primary["tp"], m_primary["fp"], m_primary["tn"], m_primary["fn"]) == (2, 1, 1, 1)
    assert m_primary["excluded_background"] == 1
    assert m_primary["excluded_unlabeled"] == 1
    assert math.isclose(m_primary["precision"], 2.0 / 3.0, abs_tol=1e-4)
    assert math.isclose(m_primary["recall"], 2.0 / 3.0, abs_tol=1e-4)
    assert math.isclose(m_primary["fpr"], 0.5, abs_tol=1e-4)

    m_bg = compute_binary_metrics(records, threshold=68.0, include_background_as_normal=True)
    assert (m_bg["tp"], m_bg["fp"], m_bg["tn"], m_bg["fn"]) == (2, 2, 1, 1)

    m_empty = compute_binary_metrics([], threshold=68.0)
    assert m_empty["precision"] == 0.0
    assert m_empty["recall"] == 0.0
    assert m_empty["f1"] == 0.0
    assert m_empty["fpr"] == 0.0


def test_eval_pcap_self_test_writes_watermarked_artifacts(tmp_path: Path):
    res_json, res_bnet = run_self_test(out_dir=tmp_path)
    for res in (res_json, res_bnet):
        assert res["synthetic_sanity_check"] is True
        assert Path(res["outputs"]["predictions_csv"]).exists()
        assert Path(res["outputs"]["summary_json"]).exists()
        assert Path(res["outputs"]["confusion_matrix_png"]).exists()
        assert "SYNTHETIC_SANITY_CHECK" in res["tag"]


def test_estimator_dsp_view_uses_estimator_specific_metrics():
    fs = 10.0
    t = np.arange(0, 60.0, 1.0 / fs)
    sig = np.sin(2.0 * np.pi * 0.5 * t) + 0.15 * np.sin(2.0 * np.pi * 1.9 * t)
    # Irregularly sampled sinusoidal event stream (breaks uniform-sampling Nyquist aliasing
    # and Dirac-comb harmonics so Lomb-Scargle resolves the exact 0.5 Hz fundamental).
    rng = np.random.default_rng(7)
    ev_t = np.sort(rng.uniform(0.0, 60.0, 180))
    ev_v = 148.0 + 40.0 * np.sin(2.0 * np.pi * 0.5 * ev_t)
    cfg = DSPConfig(fs=fs, window_sec=60.0, nperseg=256, noverlap=192, spectrum_method="welch")
    base = analyze_signal(sig, fs=fs, event_times=ev_t, event_values=ev_v, config=cfg, include_stft=False)

    v_welch = estimator_dsp_view(base, "welch")
    v_fft = estimator_dsp_view(base, "fft")
    v_ls = estimator_dsp_view(base, "lomb_scargle")

    assert v_welch is base
    assert v_fft["active_method"] == "fft"
    assert v_ls["active_method"] == "lomb_scargle"
    # Distinct estimator-specific metrics
    assert v_fft["pmr_db"] != v_welch["pmr_db"] or v_fft["spectral_entropy"] != v_welch["spectral_entropy"]
    assert v_ls["spectral_entropy"] == round(float(base["lomb_entropy"]), 4)
    assert abs(v_ls["dominant_freq"] - 0.5) <= 0.06
