"""One Guard startup pass for previously running Windows task controllers."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing

GUARD = "TASK-RSI-HARNESS-GUARD"
ADMIN = "TASK-DSH-ADMIN"


def inventory(data):
    # Do not export process command lines or unrelated process metadata.
    query = r"""
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($env:RSI_GUARD_DATA).TrimEnd('\')
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
[DateTimeOffset]::new($boot).ToUnixTimeSeconds()
foreach ($proc in (Get-CimInstance Win32_Process -Filter "Name LIKE 'rsi%.exe'")){
    $line=$proc.CommandLine
    if(!$line){throw 'incomplete inventory'}
    if($line -notmatch '(?:^|\s)--data-dir(?:=|\s+)(?:"([^"]+)"|(\S+))'){continue}
    $dir=$Matches[1]+$Matches[2]
    if(![IO.Path]::IsPathRooted($dir)){throw 'relative data directory'}
    if([IO.Path]::GetFullPath($dir).TrimEnd('\') -ne $root){continue}
    if($line -match '\btask\s+start\s+(?:--task-id(?:=|\s+))?"?([A-Za-z0-9_.-]+)"?(?:\s|$)' -and $line.Contains('--foreground')){
        $taskName=$Matches[1]
    }elseif($line -match '\btarget\s+run-loop\b' -and $line -match '--task-id(?:=|\s+)"?([A-Za-z0-9_.-]+)"?(?:\s|$)'){
        $taskName=$Matches[1]
    }else{continue}
    $plain=$line -match '^(?:"[^"]+"|\S+)\s+--data-dir\s+(?:"[^"]+"|\S+)\s+task\s+start\s+TASK-[a-zA-Z0-9_-]+\s+--foreground\s*$'
    [pscustomobject]@{task=$taskName;pid=$proc.ProcessId;guard=$line.Contains('--guard-startup');plain=$plain}|ConvertTo-Json -Compress
}
"""
    shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-Command', query],
                            env={**os.environ, "RSI_GUARD_DATA": str(data)},
                            timeout=20, check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    lines = result.stdout.splitlines()
    return int(lines[0]), [json.loads(line) for line in lines[1:]]


def guard_parent():
    # Windows virtual environments can put one python.exe redirector
    # between the embedded helper and its direct Rust parent.
    parent = os.getppid()
    shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    query = (f'$p=Get-CimInstance Win32_Process -Filter "ProcessId={parent}" -ErrorAction Stop; '
             'if($p.Name -eq "python.exe"){$p.ParentProcessId}else{$p.ProcessId}')
    result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-Command', query],
                            timeout=15, check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    return int(result.stdout.strip())


def candidates(data):
    with closing(sqlite3.connect((data / "state.db").as_uri()+"?mode=ro", uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        return {row[0]: row[1:] for row in db.execute("""
            SELECT t.id, t.status, json_extract(c.json,'$.infinite'), json_extract(l.json,'$.phase'),
                   json_extract(l.json,'$.pending_approval_version_id'),
                   json_extract(l.json,'$.stop_reason'), json_extract(c.json,'$.max_cycles'),
                   json_extract(c.json,'$.task_id')=t.id,
                   json_extract(c.json,'$.goal_contract_id')=json_extract(l.json,'$.goal_contract_id'),
                   json_extract(c.json,'$.guard_resume_default'), c.updated_at,
                   json_extract(c.json,'$.guard_resume_pid'),
                   json_extract(c.json,'$.workspace_root'), json_extract(c.json,'$.eval_dir'),
                   json_extract(c.json,'$.dsh_config'), json_extract(c.json,'$.dsh_workdir'),
                   json_extract(c.json,'$.dsh_state_dir'), json_extract(c.json,'$.sync_active_best_to')
            FROM task_runner_configs c JOIN tasks t ON t.id=c.task_id
            JOIN target_loop_states l ON l.task_id=t.id
            WHERE json_extract(t.json,'$.kind')='LongRunning'
              AND json_extract(t.json,'$.status')=t.status
              AND json_extract(t.json,'$.id')=t.id
              AND json_extract(l.json,'$.task_id')=t.id
              AND json_extract(l.json,'$.infinite_mode')=1
              AND json_extract(c.json,'$.total_max_generations') IS NULL
            ORDER BY t.id
        """)}


def eligible(data, task, row):
    if not row or not re.fullmatch(r"TASK-[a-zA-Z0-9_-]+", task):
        return False
    status, infinite, phase, approval, reason, limit, identity, contract = row[:8]
    if any(path is not None and (not isinstance(path, str) or not Path(path).is_absolute())
           for path in row[11:]):
        return False
    return (status == 'Active' and infinite == 1 and identity == 1 and contract == 1
            and limit is None and approval is None and phase in ('Idle', 'Resting', 'Dispatched')
            and reason not in ('awaiting_owner_approval', 'budget_exhausted_waiting_revision')
            and not os.path.lexists(data/'STOP')
            and not os.path.lexists(data/'runners'/(task+'.stop')))


def handoff(data, task, row, boot, processes):
    if not eligible(data, task, row):
        return 'held'
    running = [p for p in processes if p['task'] == task]
    if running:
        return 'present' if len(running) == 1 else 'conflict'
    marker = data/'runners'/(task+'.pid')
    if not marker.is_file() or marker.resolve(strict=True) != marker:
        return 'no_prior_runner'
    if marker.stat().st_mtime >= boot or not re.fullmatch(r'[1-9][0-9]*', marker.read_text('ascii').strip()):
        return 'inspect_pid'
    if row[8] == 1:
        if row[10] != int(marker.read_text('ascii').strip()):
            return 'inspect_pid'
    else:
        consent = data/'runners'/(task+'.guard-default.json')
        if (row[8] is not None or not consent.is_file() or consent.resolve() != consent
                or json.loads(consent.read_text('utf-8')) !=
                [task, int(marker.read_text('ascii').strip()), row[9], marker.stat().st_mtime_ns]):
            return 'custom_or_unverified'
    return 'resume'


def enroll_running(data):
    """Explicit one-time registration of an already running, plain legacy foreground launch."""
    boot, processes = inventory(data)
    result = {}
    for task, row in candidates(data).items():
        if not eligible(data, task, row) or row[8] is not None:
            continue
        match = [p for p in processes if p['task'] == task]
        if len(match) != 1 or not match[0].get('plain'):
            continue
        pid = match[0]['pid']
        marker = data/'runners'/(task+'.pid')
        if (not marker.is_file() or marker.resolve() != marker or marker.stat().st_mtime < boot
                or marker.read_text('ascii').strip() != str(pid)):
            continue
        path = data/'runners'/(task+'.guard-default.json')
        with path.open('x', encoding='utf-8') as file:
            json.dump([task, pid, row[9], marker.stat().st_mtime_ns], file)
        result[task] = 'enrolled'
    return result


def start_controller(data, runner, task, guard_pid=None, plan=False):
    boot, processes = inventory(data)
    rows = candidates(data)
    if guard_pid is not None:
        guards = [p for p in processes if p['task'] == GUARD]
        if (len(guards) != 1 or guards[0]['pid'] != guard_pid or not guards[0]['guard']
                or not eligible(data, GUARD, rows.get(GUARD))
                or (data/'runners'/(GUARD+'.pid')).read_text('ascii').strip() != str(guard_pid)):
            return 'guard_unavailable'
    decision = handoff(data, task, rows.get(task), boot, processes)
    if plan or decision != 'resume':
        return decision
    # Guard and Admin use the same checked SDK with separate task configurations.
    env = os.environ.copy()
    if task in (ADMIN, GUARD) and (data.parent/'instance.json').exists():
        if (Path.cwd().parent/'.rsi-vis-runtime'/'data').resolve() != data:
            return 'admin_preflight_required'
        helper = Path.cwd()/'deploy'/'dsh_admin_sdk.py'
        if not helper.is_file():
            return 'admin_preflight_required'
        check = subprocess.run([sys.executable, '-I', '-B', str(helper), 'env', '--task', task],
                               timeout=40, capture_output=True, check=True)
        settings = json.loads(check.stdout)
        # Guard invokes the peer recovery helper using python.exe.
        scripts = str(Path(sys.executable).parent)
        env["PATH"] = os.pathsep.join([scripts, *(
            item for item in env.get("PATH", "").split(os.pathsep)
            if os.path.normcase(os.path.normpath(item)) != os.path.normcase(scripts)
        )])
        if settings:
            for name in ('PYTHONPATH','PYTHONSAFEPATH','PYTHONDONTWRITEBYTECODE','PYTHONNOUSERSITE','DSH_BIN'):
                env[name] = settings[name]
    marker = data/'runners'/(task+'.pid')
    cmd = [str(runner), '--data-dir', str(data), 'task', 'start', task, '--foreground']
    if task == GUARD:
        cmd.append('--guard-startup')
    latest = candidates(data)
    if latest.get(task) != rows.get(task) or not eligible(data, task, latest.get(task)) or marker.stat().st_mtime >= boot:
        return 'held'
    if guard_pid is not None and not eligible(data, GUARD, latest.get(GUARD)):
        return 'guard_unavailable'
    # On Windows rename never replaces an existing destination. This also
    # claims the prior PID once, even if another startup is racing us.
    marker.rename(marker.with_name(f'{task}.pid.before-{boot}'))
    child = subprocess.Popen(cmd, cwd=Path.cwd(), env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)
    for _ in range(60):
        if child.poll() is not None:
            return 'exited'
        if marker.is_file() and marker.read_text('ascii').strip() == str(child.pid):
            return 'started'
        time.sleep(0.2)
    return 'unverified'


def run(data, runner, peers=False, plan=False, parent=None):
    if peers and parent is None:
        parent = guard_parent()
    rows = candidates(data)
    if GUARD not in rows:
        return {GUARD: 'not_registered'}
    if not peers and not plan:
        help_result = subprocess.run([runner, 'task', 'start', '--help'], capture_output=True, timeout=10, check=True)
        if b'--guard-startup' not in help_result.stdout:
            return {GUARD: 'upgrade_required'}
        started = time.time_ns()
        outcome = start_controller(data, runner, GUARD)
        if outcome != 'started':
            return {GUARD: 'already_running_no_new_pass' if outcome == 'present' else outcome}
        folder = data/'runners'
        pid = int((folder/(GUARD+'.pid')).read_text('ascii').strip())
        for _ in range(120):
            for path in folder.glob(f'guard-startup-{pid}-*.json'):
                if path.stat().st_mtime_ns >= started:
                    return {GUARD: outcome, **json.loads(path.read_text('utf-8'))}
            time.sleep(1)
        return {GUARD: 'unverified'}
    result = {}
    for task in rows:
        if peers and task == GUARD:
            continue
        if not re.fullmatch(r"TASK-[a-zA-Z0-9_-]+", task):
            continue
        try:
            result[task] = start_controller(data, runner, task, parent if peers else None, plan)
        except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError):
            result[task] = 'inspect'
        if result[task] == 'guard_unavailable':
            break
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--runner', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--peers', action='store_true')
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--enroll-running', action='store_true')
    args = parser.parse_args()
    if os.name != 'nt':
        raise ValueError('Windows required')
    data = args.data_dir.resolve(strict=True)
    runner = args.runner.resolve(strict=True)
    if not runner.is_file() or runner.suffix.lower() != '.exe' or not runner.name.lower().startswith('rsi'):
        raise ValueError('invalid runner')
    if args.enroll_running:
        print(json.dumps(enroll_running(data), sort_keys=True))
        return 0
    parent = guard_parent() if args.peers else None
    result = run(data, runner, args.peers, args.plan, parent)
    if args.peers:
        report = data/'runners'/f'guard-startup-{parent}-{time.time_ns()}.json'
        tmp = report.with_suffix('.tmp')
        with tmp.open('x', encoding='utf-8') as file:
            json.dump(result, file, sort_keys=True)
        tmp.rename(report)
    print(json.dumps(result, sort_keys=True))
    if not args.plan and any(v in ('upgrade_required', 'inspect', 'inspect_pid', 'exited', 'conflict',
                                    'unverified', 'guard_unavailable', 'admin_preflight_required', 'custom_or_unverified')
                             for v in result.values()):
        return 1
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        sys.exit('Guard startup failed. Inspect the instance without replaying work.')
