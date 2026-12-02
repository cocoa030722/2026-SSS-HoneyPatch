"""
exp_slots.py - 14주차 실험: 세션 슬롯 수(NSLOT)에 따른 공격 요청 응답 시간

실행 (저장소 루트에서):
    make exp                                        # 빌드 + 본 측정
    python3 experiments/exp_slots.py --tag pilot  # 예비 측정 (결과 파일 이름만 다름)

변수      : 세션 슬롯 수 NSLOT (SLOTS 목록)
주 측정    : 허니패치 서버(honey), 모든 슬롯 값
보조 측정  : 비밀 삭제를 끈 허니패치(honey-noredact), 양 끝 슬롯 값만 (TA 답변 기준)
지표      : 새 연결 → 요청 → 응답 수신까지의 시간 (ms)
            공격 요청 L=64, P=ABCD / 정상 요청 L=4, P=PING
대표값     : 중앙값. 최소·최대·IQR(Q1~Q3)도 함께 기록

측정 규칙 (측정 전에 정하고 결과를 본 뒤에는 바꾸지 않는다)
    - 슬롯 값마다 서버를 새로 띄우고 HP_FILL=1로 빈 슬롯을 채운다
    - 정상 요청 블록을 먼저 잰다: 예열 WARMUP회는 버리고 REPS회 기록
      (decoy가 한 번도 생기기 전이라 fork, 비밀 삭제, decoy 정리 비용이 섞이지 않는 대조군)
    - 이어서 공격 요청 블록: 예열 WARMUP회는 버리고 REPS회를 연속으로 기록
      (각 값에는 직전 decoy가 종료되며 드는 비용이 일부 겹칠 수 있다)
    - 이 전체를 ROUNDS번 반복한다. 짝수 라운드는 조건 순서를 거꾸로 해 순서 효과를 드러낸다
    - 모든 값을 그대로 저장한다
    - 측정값은 제외하지 않는다. 응답이 기대와 다르면 valid=0으로 표시만 한다

출력 (results/)
    exp_slots_<tag>_raw.csv      측정값 전부 (한 줄 = 요청 하나)
    exp_slots_<tag>_summary.csv  조건별 요약
    exp_slots_<tag>_env.txt      실행 조건 (OS, gcc, Python, 커밋, 명령, 측정 규칙)
"""

import argparse
import csv
import os
import platform
import statistics
import subprocess
import sys
import time

# 저장소 루트 (이 파일은 experiments/ 안에 있다)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import client  # noqa: E402
from run_cases import Server  # noqa: E402

SLOTS = [4, 64, 256, 1024, 4096, 16384, 65536]   # 변수 : 슬롯 개수

NOREDACT_SLOTS = [SLOTS[0], SLOTS[-1]]           # 코멘트를 참고한 보조 측정 용도(양 끝 값)

WARMUP = 10     # 실행 직후엔 서버가 느릴 수 있어 예열 요청을 보낸다

REPS = 100      # 요청 반복 횟수
ROUNDS = 2      # 전체 반복 횟수

ATTACK = (64, "ABCD")       # 공격 요청
NORMAL = (4, "PING")        # 정상 요청
BASE_PORT = 9600            # 시작 포트, 서버마다 9601, 9602 ... 1씩 올려가며 사용


# 명령을 실행해 출력의 첫 줄을 돌려준다. 실패하거나 출력이 없으면 'unknown'
def run(cmd):
    try:
        out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=10)
        return out.stdout.strip().splitlines()[0] if out.stdout.strip() else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"

# 실행 조건. 호스트 이름이나 절대 경로는 넣지 않는다.
def env_info(args):
    dirty = run(["git", "status", "--porcelain", "--untracked-files=no"]) != "unknown"
    return [
        f"실행 시각: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"OS: {platform.system()} {platform.release()} ({platform.machine()})",
        f"배포판: {run(['sh', '-c', '. /etc/os-release && echo $PRETTY_NAME'])}",
        f"gcc: {run(['gcc', '--version'])}",
        f"Python: {platform.python_version()}",
        f"커밋: {run(['git', 'rev-parse', '--short', 'HEAD'])}"
        + (" (커밋하지 않은 수정 있음)" if dirty else ""),
        f"명령: python3 experiments/exp_slots.py {' '.join(sys.argv[1:])}".rstrip(),
        f"tag: {args.tag}",
        f"슬롯 값(honey): {args.slots}",
        f"슬롯 값(honey-noredact, 보조): {args.noredact_slots}",
        f"예열: 블록마다 {args.warmup}회(버림)  반복: 블록마다 {args.reps}회  라운드: {args.rounds}",
        "순서: 서버마다 정상 요청 블록 → 공격 요청 블록. 짝수 라운드는 조건 순서를 거꾸로",
        f"공격 요청: L={ATTACK[0]}, P={ATTACK[1]}  정상 요청: L={NORMAL[0]}, P={NORMAL[1]}",
        "서버: 슬롯 값마다 새로 실행, HP_FILL=1",
        "제외 기준: 없음 (기대와 다른 응답은 valid=0으로 표시만 함)",
    ]


# 새 연결로 요청 하나 전송
def one_request(port, req):
    L, payload = req
    try:
        st, data, sec = client.heartbeat(port, L, payload)      # 요청 전송
    except OSError:
        return None, 0
    # 정상 요청
    if req is NORMAL:
        # 기대대로 응답했는지 
        valid = st == client.ST_OK and data == payload.encode()
    # 공격 요청
    else:
        # 기대대로 응답했는지 
        valid = st == client.ST_OK and len(data) == L

    # return 값은 (걸린 시간 ms, 기대대로 응답했는지(= 1) 안했는지(= 0))
    return sec * 1000.0, int(valid)

# 측정 시작
# 서버 하나를 띄워 예열 후 공격, 정상 요청을 번갈아 측정한다
def measure(variant, nslot, port, args):
    binary = os.path.join(ROOT, "bin", f"{variant}_n{nslot}")
    if not os.path.exists(binary):
        sys.exit(f"{binary} 가 없습니다. 먼저 make exp-build 를 실행하세요.")

    rows = []
    # 서버 실행(HP_FILL 환경 변수 설정으로 빈 슬롯을 전부 채운다)
    with Server(f"exp_{variant}_n{nslot}", port, binary=binary,
                env_extra={"HP_FILL": "1"}) as srv:

        # 정상 요청 → 공격 요청 순서로 잰다
        for kind, req in (("normal", NORMAL), ("attack", ATTACK)):

            # 예열 요청은 결과를 받지 않고 버린다
            for _ in range(args.warmup):
                one_request(port, req)

            # 본 측정
            for i in range(args.reps):
                ms, valid = one_request(port, req)

                # 측정 결과 기록
                rows.append({"variant": variant, "nslot": nslot, "kind": kind,
                             "idx": i, "ms": "" if ms is None else f"{ms:.4f}",
                             "valid": valid})

        # 이 서버의 로그 파일을 줄 단위 리스트로 읽는다
        lines = srv.log_lines()
        
        # 포크 횟수
        forks = sum("[DECOY] start" in ln for ln in lines)
        
        # redacted가 들어간 첫 줄에서 숫자(지운 슬롯 수)만 꺼낸다
        redacted = next((ln.split("redacted")[1].split()[0]
                         for ln in lines if "redacted" in ln), "-")
    return rows, forks, redacted

# 결과 요약 함수
def summarize(values):
    # 값이 없으면
    if not values:
        # 개수 0
        return {"n": 0}

    # quantile(분위수) 구하기
    # n = 4, 즉 사분위수(데이터를 4등분하는 지점 3개)를 구한다
    q = statistics.quantiles(values, n=4, method="inclusive") if len(values) > 1 else [values[0]] * 3

    # n = 개수, median = 중앙값, min/max = 최소/최대, q1/q3 = 하위 25%/상위 25% 경계
    return {"n": len(values), "median": statistics.median(values),
            "min": min(values), "max": max(values), "q1": q[0], "q3": q[2]}


def main():

    # 옵션을 읽는다. 옵션이 없으면 위의 상수 값이 기본값
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--tag", default="main", help="main(본 측정) 또는 pilot(예비 측정)")
    ap.add_argument("--slots", type=int, nargs="+", default=SLOTS)
    ap.add_argument("--noredact-slots", type=int, nargs="*", default=NOREDACT_SLOTS)
    ap.add_argument("--warmup", type=int, default=WARMUP)
    ap.add_argument("--reps", type=int, default=REPS)
    ap.add_argument("--rounds", type=int, default=ROUNDS)
    args = ap.parse_args()

    outdir = os.path.join(ROOT, "results")
    os.makedirs(outdir, exist_ok=True)
    prefix = os.path.join(outdir, f"exp_slots_{args.tag}")

    # 측정을 시작하기 전에 실행 조건과 측정 규칙부터 파일로 남긴다
    env = env_info(args)
    with open(prefix + "_env.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(env) + "\n")
    print("\n".join(env))

    # 한 라운드에 측정할 (서버 종류, 슬롯 수)의 리스트
    # honey 전체(7개) → honey-noredact 보조(2개) 순서
    plan = [("honey", n) for n in args.slots] + [("honey-noredact", n) for n in args.noredact_slots]

    # raw = 모든 측정 줄을 다 모으는 리스트
    # checks = 서버마다 fork 검사 결과를 모으는 리스트
    raw, checks = [], []
    port = BASE_PORT
    for rnd in range(1, args.rounds + 1):
        print(f"\n--- 라운드 {rnd}/{args.rounds} ---")
        # 짝수 라운드는 조건 순서를 거꾸로 (측정 중 시스템 상태 변화가 슬롯 수와 겹쳐 보이지 않게)
        order = plan if rnd % 2 == 1 else list(reversed(plan))
        for variant, nslot in order:
            port += 1       # 포트 번호 + 1
            
            # 측정
            rows, forks, redacted = measure(variant, nslot, port, args)
            
            # measure()가 준 줄에는 라운드 번호가 없으므로 붙인다 (raw.csv와 라운드별 요약에서 구분하기 위해)
            for r in rows:
                r["round"] = rnd

            raw += rows

            # 공격 예열도 fork를 일으키므로 기대 fork 수 = 공격 예열 + 공격 반복 (정상 요청은 fork 없음)
            expect_forks = args.warmup + args.reps
            checks.append((rnd, variant, nslot, forks, expect_forks, redacted))

            atk = [float(r["ms"]) for r in rows if r["kind"] == "attack" and r["ms"]]
            nor = [float(r["ms"]) for r in rows if r["kind"] == "normal" and r["ms"]]
            bad = sum(1 for r in rows if not r["valid"])
            print(f"  {variant:15s} NSLOT={nslot:6d}  공격 중앙값 {statistics.median(atk):7.3f} ms"
                  f"  정상 중앙값 {statistics.median(nor):7.3f} ms"
                  f"  | fork {forks}/{expect_forks}  redacted {redacted}  기대와 다른 응답 {bad}")

    # 요청 결과 원본 저장
    fields = ["round", "variant", "nslot", "kind", "idx", "ms", "valid"]
    with open(prefix + "_raw.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(raw)

    # 요약: 라운드별 + 전체(all)
    sfields = ["round", "variant", "nslot", "kind", "n", "median", "min", "max", "q1", "q3", "invalid"]
    
    # 조건(라운드, 서버, 슬롯 수, 요청 종류)별로 값을 골라 요약한다
    # round = 1, 2는 라운드별, "all"은 두 라운드를 합친 값
    summary = []
    for rnd in list(range(1, args.rounds + 1)) + ["all"]:
        for variant, nslot in plan:
            for kind in ("attack", "normal"):
                sel = [r for r in raw if r["variant"] == variant and r["nslot"] == nslot
                       and r["kind"] == kind and (rnd == "all" or r["round"] == rnd)]
                vals = [float(r["ms"]) for r in sel if r["ms"]]
                s = summarize(vals)
                s.update({"round": rnd, "variant": variant, "nslot": nslot, "kind": kind,
                          "invalid": sum(1 for r in sel if not r["valid"])})
                for k in ("median", "min", "max", "q1", "q3"):
                    if k in s:
                        s[k] = f"{s[k]:.4f}"
                summary.append(s)

    # 요약 파일 저장
    with open(prefix + "_summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=sfields)
        w.writeheader()
        w.writerows(summary)

    # 전체 라운드 합친 표
    print("\n===== 요약 (전체 라운드, 단위 ms) =====")
    print(f"{'variant':15s} {'NSLOT':>6s}  {'kind':6s} {'n':>4s} {'median':>9s} {'Q1':>9s} {'Q3':>9s} {'min':>9s} {'max':>9s}")
    for s in summary:
        if s["round"] == "all":
            print(f"{s['variant']:15s} {s['nslot']:6d}  {s['kind']:6s} {s['n']:4d} "
                  f"{s['median']:>9s} {s['q1']:>9s} {s['q3']:>9s} {s['min']:>9s} {s['max']:>9s}")

    # 모든 서버에서 fork 수 == 공격 예열 + 공격 반복이면 True (모든 공격이 decoy를 거쳤다는 뜻)
    # True면 종료 코드 0, 하나라도 다르면 1
    fork_ok = all(c[3] == c[4] for c in checks)
    print(f"\nfork 수 확인: {'모든 조건에서 공격 수와 일치' if fork_ok else '불일치 있음 (위 라운드 출력 참고)'}")
    print(f"저장: results/exp_slots_{args.tag}_raw.csv, _summary.csv, _env.txt")
    return 0 if fork_ok else 1


if __name__ == "__main__":
    sys.exit(main())
