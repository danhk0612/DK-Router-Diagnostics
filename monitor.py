import time
from datetime import datetime, timezone
import json
from pathlib import Path
import uuid


def repeat(sample, count, interval, *, wait=time.sleep, cancel=None, folder=None, mode=None, source=None):
    if not 1 <= count <= 1440 or not 1 <= interval <= 3600 or (count - 1) * interval > 86400:
        raise ValueError("1~1440회, 간격 1~3600초, 대기시간 합계 최대 24시간입니다.")
    record = {"id": uuid.uuid4().hex, "mode": mode, "source": source, "requested": count,
              "interval_seconds": interval, "reports": [], "state": "RUNNING",
              "started_utc": datetime.now(timezone.utc).isoformat()}
    path = None
    if folder is not None and count > 1:
        directory = Path(folder) / "series"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / (record["id"] + ".json")

    def persist(state):
        if path is None:
            return
        record["state"] = state
        record["updated_utc"] = datetime.now(timezone.utc).isoformat()
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(path)

    persist("RUNNING")
    try:
        for index in range(count):
            if index:
                if cancel is None:
                    wait(interval)
                else:
                    cancel.wait(interval)
            if cancel is not None and cancel.is_set():
                persist("ABORTED")
                return "ABORTED"
            report_id = sample()
            if path is not None:
                record["reports"].append(report_id)
                persist("RUNNING")
    except KeyboardInterrupt:
        persist("ABORTED")
        raise
    except Exception:
        persist("ERROR")
        raise
    persist("COMPLETED")
    return "COMPLETED"
