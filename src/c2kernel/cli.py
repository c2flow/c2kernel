"""CLI entrypoint for `c2kernel`."""

import argparse
import json
from pathlib import Path
import sys

from c2kernel import hosts, probe, problem, profiles, setup


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="c2kernel", description="c2kernel autonomous kernel research CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    host_parser = sub.add_parser("host", help="Inspect, probe, or set up remote hosts")
    host_sub = host_parser.add_subparsers(dest="host_command", required=True)

    list_parser = host_sub.add_parser("list", help="List configured hosts (passwords redacted)")
    list_parser.add_argument("--lab", default=None, help="Override lab directory (default: $C2KERNEL_LAB_DIR or ./.c2kernel)")
    list_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    probe_parser = host_sub.add_parser("probe", help="Run SSH + SFTP handshake probe against a host")
    probe_parser.add_argument("name", help="Host section name under [hosts.<name>]")
    probe_parser.add_argument("--lab", default=None, help="Override lab directory (default: $C2KERNEL_LAB_DIR or ./.c2kernel)")
    probe_parser.add_argument("--timeout", type=int, default=probe.DEFAULT_PROBE_TIMEOUT, help="SSH probe timeout in seconds")
    probe_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON probe report")

    profiles_parser = host_sub.add_parser("profiles", help="List installed c2kernel.hosts profiles offline")
    profiles_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    setup_parser = host_sub.add_parser("setup", help="Set up an isolated remote runtime stack on a host")
    setup_parser.add_argument("name", help="Host section name under [hosts.<name>]")
    setup_parser.add_argument("--profile", default=None, help="Override host profile name for this run")
    setup_parser.add_argument("--lab", default=None, help="Override lab directory (default: $C2KERNEL_LAB_DIR or ./.c2kernel)")
    setup_parser.add_argument("--check-only", action="store_true", help="Read-only preflight and readiness check (zero remote writes)")
    setup_parser.add_argument("--timeout", type=int, default=setup.DEFAULT_SETUP_TIMEOUT, help="Overall setup timeout in seconds")
    setup_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON setup report")

    workspace = sub.add_parser("problem", help="Prepare a problem workspace").add_subparsers(
        dest="action", required=True)
    init = workspace.add_parser("init")
    init.add_argument("problem_dir", type=Path)
    init.add_argument("--problem-id")
    init.add_argument("--evaluator", default="command")
    init.add_argument("--primary-metric", default="speedup")
    init.add_argument("--lower-is-better", action="store_true")
    sync = workspace.add_parser("sync-wiki")
    run = sub.add_parser("eval", help="Freeze and evaluate a candidate")
    run.add_argument("candidate", type=Path)
    run.add_argument("--hypothesis")
    status = sub.add_parser("status", help="List results and rankings")
    status.add_argument("--all", action="store_true")
    show = sub.add_parser("show", help="Inspect a published run")
    show.add_argument("run_id")
    for cmd in (init, sync):
        cmd.add_argument("--wiki-src", type=Path)
    for cmd in (init, sync, run, status, show):
        cmd.add_argument("--lab", type=Path)
    for cmd in (sync, run, status, show):
        cmd.add_argument("--problem", type=Path)
    for cmd in (init, sync, run, status, show):
        cmd.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _workspace(args):
    if args.command == "problem" and args.action == "init":
        root = problem.init_problem(args.problem_dir, problem.problem_lab(args.lab), problem_id=args.problem_id,
                                    evaluator=args.evaluator, primary_metric=args.primary_metric,
                                    higher_is_better=not args.lower_is_better, wiki_src=args.wiki_src)
        result = {"problem_dir": str(root)}
    else:
        root = problem.find_problem(args.problem)
        if args.command == "problem":
            source = args.wiki_src or problem.problem_lab(args.lab, root).parent / "wiki"
            result = {"wiki": str(problem.sync_wiki(root, source))}
        elif args.command == "eval":
            result = problem.evaluate(root, problem.problem_lab(args.lab, root), args.candidate, args.hypothesis)
        elif args.command == "status":
            result = problem.status(root, problem.problem_lab(args.lab, root, optional=True), all_definitions=args.all)
        else:
            result = problem.show(root, args.run_id, lambda: problem.problem_lab(args.lab, root, optional=True))
    if args.command == "eval" and not args.as_json:
        print(f"{result['status']}  {root / 'runs' / result['run_id']}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(args.command == "eval" and result["status"] != "passed")


def _cmd_host_list(args):
    loaded = hosts.load_hosts(lab_dir=args.lab)
    redacted = {name: hosts.redact_record(record) for name, record in sorted(loaded.items())}
    if args.as_json:
        print(json.dumps({"hosts_file": str(hosts.hosts_path(args.lab)), "hosts": redacted}, ensure_ascii=False, indent=2))
        return 0
    if not redacted:
        print(f"No hosts configured in {hosts.hosts_path(args.lab)}")
        return 0
    for name, info in redacted.items():
        endpoint = f"{info['user']}@" if info.get("user") else ""
        endpoint += info["address"]
        if info.get("port"):
            endpoint += f":{info['port']}"
        extras = []
        if "devices" in info:
            extras.append(f"devices={info['devices']}")
        if "profile" in info:
            extras.append(f"profile={info['profile']}")
        if "work_root" in info:
            extras.append(f"work_root={info['work_root']}")
        suffix = (" " + " ".join(extras)) if extras else ""
        print(f"{name}\t{endpoint}\tauth={info['auth']}{suffix}")
    return 0


def _cmd_host_probe(args):
    report = probe.probe_host(args.name, lab_dir=args.lab, timeout=args.timeout)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(probe.format_probe_summary(report))
    return 0


def _cmd_host_profiles(args):
    discovered = profiles.discover_profiles()
    items = [profiles.summarize_identity(identity) for identity in discovered.values()]
    if args.as_json:
        print(json.dumps({"profiles": items}, ensure_ascii=False, indent=2))
        return 0
    if not items:
        print("No host profiles installed (entry point group: c2kernel.hosts)")
        return 0
    for item in items:
        print(
            f"{item['profile']}\tfamily={item['device_family']}\t"
            f"stack={item['stack_id']}@{item['stack_version']}\t"
            f"arch={item['target_arch']}\twheels={item['wheel_count']}\n"
            f"  lock_sha256={item['lock_sha256']}\n"
            f"  recipe_sha256={item['recipe_sha256']}"
        )
    return 0


def _cmd_host_setup(args):
    def _announce(req_id: str) -> None:
        print(f"c2kernel host setup request_id={req_id}", file=sys.stderr, flush=True)

    result = setup.setup_host(
        args.name,
        profile_override=args.profile,
        lab_dir=args.lab,
        check_only=args.check_only,
        timeout=args.timeout,
        on_start=_announce,
    )
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(setup.format_setup_summary(result))

    if args.check_only:
        return (
            0
            if (
                result.get("status") == "ok"
                and result.get("preflight_ok") is True
                and result.get("verified_ready_matches") is True
            )
            else 1
        )
    return 0 if result.get("status") in ("ok", "reused") else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command != "host":
            return _workspace(args)
        if args.command == "host" and args.host_command == "list":
            return _cmd_host_list(args)
        if args.command == "host" and args.host_command == "probe":
            return _cmd_host_probe(args)
        if args.command == "host" and args.host_command == "profiles":
            return _cmd_host_profiles(args)
        if args.command == "host" and args.host_command == "setup":
            return _cmd_host_setup(args)
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
