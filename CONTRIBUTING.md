# Working in parallel

List available work with the GitHub CLI. This reads the current dependency
counts, so finishing a prerequisite makes the next task visible.

```sh
gh api --paginate 'repos/chubo-dev/drbd-csi/issues?state=open&per_page=100' \
  --jq '.[] | select(.pull_request == null and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'
```

1. Choose an open issue with no open blockers. Check for an existing branch,
   pull request or owner. Claim the issue on GitHub before editing.
2. Use a separate branch and worktree for each issue. Identify the files you
   expect to change. Coordinate edits to shared manifests, generated bindings
   and CI with the owner of the affected area.
3. Agree on shared types and observable behavior first. Once an interface
   lands, independent adapters can proceed against its conformance tests.
   If a dependency changes, update GitHub's **Blocked by** links and the
   issue description together.
4. Open a focused pull request with the issue number, observed results and
   any untested paths. Keep unrelated fixes in separate changes.
5. A reviewer other than the implementer checks the diff at the current head,
   reruns relevant tests and checks an adverse case. Resolve safety findings
   before merging. Close issues when their acceptance criteria have evidence.

For agent-assisted work, one implementer owns each branch. The supervising
reviewer coordinates shared interfaces, reproduces failures and checks the
final revision independently. Use GitHub as the shared record of decisions.

## Storage tests

Use only identified disposable guest disks. Isolate concurrent fixtures by
disk directory, network and port range. Serialize destructive tests on shared
guests. Record the workload, fault schedule, guest versions and cleanup result.
Keep credentials, generated machine configurations and raw device contents out
of logs and artifacts. Cloud runs require a specific target and agreed budget.
