"""Summarize recurring detections for analyst review."""

from datetime import timedelta

from tde.schema import iso_utc, utc_now
from tde.store import Store


def tune_report(store: Store, days: int = 7) -> dict:
    start = iso_utc(utc_now() - timedelta(days=days))
    with store.connect() as db:
        rules = [dict(row) for row in db.execute("""
            SELECT rule_id, sum(occurrences) AS matches, sum(status='false_positive') AS false_positives
            FROM alerts WHERE ts>=? GROUP BY rule_id ORDER BY matches DESC, rule_id LIMIT 10
        """, (start,))]
        ips = [dict(row) for row in db.execute("""
            SELECT src_ip, sum(occurrences) AS matches, count(DISTINCT rule_id) AS rules
            FROM alerts WHERE ts>=? AND src_ip IS NOT NULL
            GROUP BY src_ip ORDER BY matches DESC, src_ip LIMIT 10
        """, (start,))]
    suggestions = [
        f"Review {row['rule_id']} and consider increasing its threshold after testing against known incidents."
        for row in rules if row["false_positives"] or row["matches"] >= 10
    ]
    suggestions.extend(
        f"Verify ownership of {row['src_ip']}. If its activity is expected, consider a narrow rule suppression or allowlist entry."
        for row in ips if row["matches"] >= 5
    )
    return {"days": days, "rules": rules, "source_ips": ips, "suggestions": suggestions}
