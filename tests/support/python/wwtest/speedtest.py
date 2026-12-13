"""Validate the SpeedTestClient aggregate for shell workloads and QUIC."""

import argparse
import json
from pathlib import Path


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field in SpeedTestClient summary")
    return fields


def client_summary(output, settings, *, allow_packet_loss=False):
    """Check completion and measured progress without imposing a minimum rate."""
    marker = "SpeedTestClient: json-summary "
    if output.count(marker) != 1:
        raise ValueError("expected exactly one SpeedTestClient JSON summary")
    line = output.partition(marker)[2].partition("\n")[0]
    report = json.loads(line.rstrip().removesuffix("\x1b[0m"), object_pairs_hook=_unique_fields)
    if not isinstance(report, dict):
        raise ValueError("SpeedTestClient summary must be an object")
    for field in ("streams", "failed", "sent_bytes", "received_bytes", "lost_packets", "validation_errors"):
        if type(report.get(field)) is not int or report[field] < 0:
            raise ValueError(f"missing or invalid {field} in SpeedTestClient summary")
    if (report.get("success") is not True or report["failed"] or report["validation_errors"]
            or report["streams"] != settings.get("connection-count", 1)
            or report.get("verification_enabled") is not settings.get("verify-payload", False)
            or (report["lost_packets"] and not allow_packet_loss)):
        raise ValueError(f"failed or inconsistent SpeedTestClient result: {report}")

    direction = settings.get("direction", "upload")
    upload = direction in ("upload", "UPLOAD", "send", "bidirectional", "both", "BOTH")
    download = direction in ("download", "DOWNLOAD", "receive", "bidirectional", "both", "BOTH")
    if (not (upload or download) or bool(report["sent_bytes"]) != upload
            or bool(report["received_bytes"]) != download):
        raise ValueError(f"unexpected measured bytes for {direction}: {report}")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--allow-packet-loss", action="store_true")
    args = parser.parse_args()
    config = json.loads((args.run_dir / "config.json").read_text())
    client, = (node for node in config["nodes"] if node["type"] == "SpeedTestClient")
    output = (args.run_dir / "stdout.log").read_text(errors="replace")
    report = client_summary(output, client["settings"], allow_packet_loss=args.allow_packet_loss)
    if args.allow_packet_loss:
        print(f"SpeedTestClient measured packet loss: {report['lost_packets']}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError) as error:
        raise SystemExit(str(error)) from error
