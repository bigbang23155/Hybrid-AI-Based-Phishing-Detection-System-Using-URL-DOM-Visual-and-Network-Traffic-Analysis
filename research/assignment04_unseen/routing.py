"""Disagreement is an evidence request. The compatibility binary score is retained."""


def decision(specialist, visual=None, full=None):
    score = full if full is not None else specialist
    votes = [s for s in (full, specialist, visual) if s is not None]
    uncertain = len({v >= 0.5 for v in votes}) > 1
    return dict(
        score=float(score),
        prediction=int(score >= 0.5),
        requires_evidence=uncertain,
        available_scores=len(votes),
        disposition="needs_more_evidence"
        if uncertain
        else "phishing"
        if score >= 0.5
        else "normal",
    )
