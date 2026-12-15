# Formal Optimality Analysis of HNDL Migration Scheduling

This note provides the formal scheduling-theory foundation supporting the
adaptive migration scheduler (`simulator/scheduler.py`) and explains the exact
boundary between global optimality and the `N <= 8` exact-oracle crossover
regime (`simulator/exact_oracle.py`).

## 1. Problem Formulation

Consider $n$ eligible records $i \in \{1, \dots, n\}$ awaiting post-quantum
key-wrapping migration. Each record $i$ has:
- An HNDL exposure weight $w_i > 0$, representing the marginal risk-reduction
  rate (expected confidentiality loss per unit delay while still wrapped under
  a pre-quantum key).
- A per-record service vector $(t_{\text{KMS}, i},\; t_{\text{IO}, i},\; t_{\text{CPU}, i}/W)$
  across the three pipeline stages: KMS API/HSM calls, storage I/O, and
  $W$-worker CPU encryption.

Let $C_i(\pi)$ denote the completion time of record $i$ under permutation
$\pi$. The cumulative HNDL exposure during migration is proportional to the
total weighted completion time:
$$J(\pi) = \sum_{i=1}^{n} w_i C_i(\pi).$$

## 2. Theorem 1 (Global Optimality of Risk-Weighted Shortest Processing Time)

**Theorem 1.** *Suppose one pipeline stage strictly dominates across all
eligible records—either the KMS-bound regime
($t_{\text{KMS}, i} \ge \max(t_{\text{IO}, i}, t_{\text{CPU}, i}/W)$ for all $i$)
or the I/O-bound regime
($t_{\text{IO}, i} \ge \max(t_{\text{KMS}, i}, t_{\text{CPU}, i}/W)$ for all $i$).
Let $p_i$ denote the bottleneck processing time of record $i$. Then a
permutation $\pi^*$ minimizes $J(\pi) = \sum_{i=1}^{n} w_i C_i(\pi)$ globally
across all $n!$ schedules if and only if it orders records in non-increasing
order of the risk-to-time ratio (Smith's WSPT rule):*
$$\frac{w_{\pi^*(1)}}{p_{\pi^*(1)}} \ge \frac{w_{\pi^*(2)}}{p_{\pi^*(2)}} \ge \dots \ge \frac{w_{\pi^*(n)}}{p_{\pi^*(n)}}.$$

**Proof (Adjacent Pairwise Interchange).**
In a single-bottleneck non-preemptive pipeline with no release-date
constraints ($r_i = 0$), the completion time of the $k$-th scheduled record
under permutation $\pi$ is $C_{\pi(k)}(\pi) = \sum_{j=1}^{k} p_{\pi(j)}$.
Suppose $\pi$ is an optimal schedule that violates the WSPT order. Then there
exists at least one adjacent pair $(a, b) = (\pi(k), \pi(k+1))$ such that
$$\frac{w_a}{p_a} < \frac{w_b}{p_b} \iff w_a p_b < w_b p_a.$$
Let $\pi'$ be the schedule obtained by swapping $a$ and $b$ while keeping all
other positions unchanged. For every $j \notin \{k, k+1\}$, $C_{\pi'(j)}(\pi') = C_{\pi(j)}(\pi)$
because the prefix sum of processing times up to $k-1$ and from $k+2$ onward is
invariant. For $a$ and $b$:
- $C_b(\pi') = C_a(\pi) - p_a + p_b$? More precisely, letting $T = \sum_{j=1}^{k-1} p_{\pi(j)}$:
  - Under $\pi$: $C_a(\pi) = T + p_a$, $C_b(\pi) = T + p_a + p_b$.
  - Under $\pi'$: $C_b(\pi') = T + p_b$, $C_a(\pi') = T + p_b + p_a$.

Therefore,
$$J(\pi) - J(\pi') = w_a (T + p_a) + w_b (T + p_a + p_b) - w_b (T + p_b) - w_a (T + p_b + p_a) = w_b p_a - w_a p_b > 0.$$
Thus $\pi'$ achieves strictly lower weighted completion time than $\pi$,
contradicting the optimality of $\pi$. By finite transitivity, any schedule
satisfying $w_{\pi^*(1)}/p_{\pi^*(1)} \ge \dots \ge w_{\pi^*(n)}/p_{\pi^*(n)}$
is globally optimal across all $n!$ permutations. $\square$

## 3. Corollary 1 (DEK-Only $O(1)$ Scaling and AWS Empirical Grounding)

**Corollary 1.** *Under DEK-only migration (`sidecar_dek_rewrap` or
`metadata_copy_rewrap`), the per-record bottleneck time $p_i^{\text{DEK}}$ is
$O(1)$ with respect to payload size $S_i$, whereas under full-payload rotation
$p_i^{\text{full}}(S_i) = \Theta(S_i)$.*

In our AWS `ap-northeast-2` empirical measurements (`paper/artifacts/aws_s3_migration.csv`):
- **DEK-only `metadata_copy_rewrap`** stays nearly constant across a $1024\times$
  payload increase: `442.88 ms` (`4 KiB`), `454.82 ms` (`256 KiB`), and
  `489.79 ms` (`4 MiB`).
- **DEK-only `sidecar_dek_rewrap`** likewise remains flat: `537.87 ms`
  (`4 KiB`), `535.27 ms` (`256 KiB`), and `526.24 ms` (`4 MiB`).
- **`full_payload_rotation`** grows with payload transfer from `642.16 ms`
  (`4 KiB`) to `669.45 ms` (`256 KiB`) to `937.80 ms` (`4 MiB`), yielding a
  `1.78x–1.91x` end-to-end speedup for DEK-only migration at `4 MiB` and
  eliminating the need for two KMS round-trips (`Decrypt + GenerateDataKey`,
  `~245 ms`) in favor of a single `KMS ReEncrypt` (`124.61 ms` p50).

## 4. Boundary Remark (Mixed-Bottleneck Two-Stage Flow Shop)

When neither KMS nor I/O strictly dominates across all records (e.g., mixed
small and large objects where $t_{\text{KMS}, i} > t_{\text{IO}, i}$ for small
records and $t_{\text{KMS}, j} < t_{\text{IO}, j}$ for large records), the
pipeline reduces to a two-machine flow shop minimizing total weighted
completion time ($F2 \mid \mid \sum w_i C_i$), which is strongly NP-hard.
This characterizes the exact crossover region where `simulator/exact_oracle.py`
evaluates all $N! \le 8!$ permutations to bound the empirical suboptimality gap
of greedy WSPT heuristics.
