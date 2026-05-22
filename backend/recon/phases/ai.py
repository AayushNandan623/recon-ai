from sqlalchemy import select

from db.models import Asset, Finding, Target
from db.session import async_session
from intelligence.ai import explain_takeover, generate_scan_summary, prioritize_findings_batch
from recon.capabilities import registry
from recon.progress import phase_done, phase_started


async def run_ai_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "ai")
    if not registry.available("ai.llm"):
        result = {"skipped": True, "reason": "no LLM API key configured"}
        await phase_done(scan_run_id, "ai", result)
        return result

    async with async_session() as session:
        target = await session.get(Target, target_id)
        findings = (
            await session.execute(
                select(Finding)
                .where(Finding.target_id == target_id)
                .where(Finding.status != "false_positive")
                .order_by(Finding.created_at.desc())
                .limit(90)
            )
        ).scalars().all()

    scored = 0
    for index in range(0, len(findings), 30):
        batch = findings[index : index + 30]
        try:
            scores = await prioritize_findings_batch(batch, target.name if target else "target")
        except Exception:
            continue
        async with async_session() as session:
            for score in scores:
                finding = await session.get(Finding, int(score.get("id", 0)))
                if not finding:
                    continue
                finding.ai_priority_score = int(score.get("priority_score", 0))
                finding.ai_bounty_likelihood = score.get("bounty_likelihood")
                finding.ai_explanation = score.get("reasoning")
                finding.ai_suggested_action = score.get("suggested_action")
                scored += 1
            await session.commit()

    async with async_session() as session:
        takeovers = (
            await session.execute(
                select(Finding)
                .where(Finding.target_id == target_id)
                .where(Finding.finding_type == "takeover_candidate")
                .limit(20)
            )
        ).scalars().all()
        for finding in takeovers:
            asset = await session.get(Asset, finding.asset_id)
            if not asset:
                continue
            explanation = await explain_takeover(asset, finding)
            if explanation:
                finding.ai_explanation = explanation.get("explanation")
                finding.ai_suggested_action = "\n".join(
                    explanation.get("verification_steps", [])
                )
        await session.commit()

    async with async_session() as session:
        target = await session.get(Target, target_id)
        assets = (
            await session.execute(select(Asset).where(Asset.target_id == target_id))
        ).scalars().all()
        top_findings = (
            await session.execute(
                select(Finding)
                .where(Finding.target_id == target_id)
                .order_by(Finding.ai_priority_score.desc().nulls_last())
                .limit(5)
            )
        ).scalars().all()
        stats = {
            "target_name": target.name if target else str(target_id),
            "total_subdomains": len(assets),
            "alive_count": sum(1 for asset in assets if asset.is_alive),
            "new_count": sum(1 for asset in assets if asset.is_new),
            "takeover_count": sum(1 for asset in assets if asset.is_takeover_candidate),
            "top_findings": "\n".join(f"- {f.title} ({f.asset_value})" for f in top_findings),
        }
        summary = await generate_scan_summary(stats)
        from db.models import ScanRun

        scan = await session.get(ScanRun, scan_run_id)
        if scan:
            scan.ai_summary = summary
        await session.commit()

    result = {"skipped": False, "findings_scored": scored}
    await phase_done(scan_run_id, "ai", result)
    return result
