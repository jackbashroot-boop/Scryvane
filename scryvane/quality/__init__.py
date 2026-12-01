"""Scryvane quality gauntlet — brutal testing that runs on every change.

Stages (all nine techniques the operator asked for):

  q1_fuzz        fuzzing            random/malformed input storms
  q2_boundary    boundary/edge     exactly-at-limit and off-by-one values
  q3_negative    negative testing  invalid types, wrong methods, hostile shapes
  q4_stress      stress            concurrency + sustained load, latency/RSS
  q5_soak        soak/endurance    long run, leak detection (RSS/fd/threads)
  q6_faultinject fault injection   crashing/hanging/lying subprocesses, chaos
  q7_mutation    mutation testing  break the code, prove tests notice

Driven by `gauntlet.py`, which randomizes stage order, runs the existing
suites (unit + attack vectors + 11-agent swarm) too, and re-runs until clean.
"""
