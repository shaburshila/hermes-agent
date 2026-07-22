"""Regression coverage for independent implementation -> review handoffs."""
from __future__ import annotations

from pathlib import Path

import pytest

from hermes_cli import kanban_db as kb


@pytest.fixture
def kanban_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    kb.init_db()
    return home


def test_review_handoff_preserves_implementation_and_uses_independent_reviewer(
    kanban_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review is its own runnable card, never a second backend run."""
    monkeypatch.setattr("hermes_cli.profiles.profile_exists", lambda _name: True)
    spawned: list[tuple[str, str]] = []

    def spawn(task, workspace, board=None):
        spawned.append((task.id, task.assignee))
        return 123

    with kb.connect() as conn:
        implementation = kb.create_task(conn, title="implement", assignee="backend")
        integration = kb.create_task(
            conn, title="integrate", assignee="release-manager", parents=[implementation],
        )
        claimed = kb.claim_task(conn, implementation)
        assert claimed is not None

        review_id = kb.handoff_to_review(
            conn,
            implementation,
            reviewer_assignee="qa",
            reason="verify implementation",
            expected_run_id=claimed.current_run_id,
        )

        canonical = kb.get_task(conn, implementation)
        review = kb.get_task(conn, review_id)
        assert canonical.status == "done"
        assert canonical.assignee == "backend"
        assert review.status == "ready"
        assert review.assignee == "qa"
        assert review.workspace_path == canonical.workspace_path
        assert kb.get_task(conn, integration).status == "ready"

        first = kb.dispatch_once(conn, spawn_fn=spawn)
        assert [task_id for task_id, *_ in first.spawned].count(review_id) == 1
        assert (review_id, "qa") in spawned
        assert kb.handoff_to_review(
            conn, implementation, reviewer_assignee="qa", reason="retry",
        ) == review_id
        assert not kb.dispatch_once(conn, spawn_fn=spawn).spawned

        review_run = kb.get_task(conn, review_id).current_run_id
        assert review_run is not None
        assert kb.complete_task(conn, review_id, summary="review passed", expected_run_id=review_run)
        kinds = [row["kind"] for row in conn.execute(
            "SELECT kind FROM task_events WHERE task_id = ? ORDER BY id", (implementation,)
        )]
        assert kinds.count("implementation_complete") == 1
