# Working rules for agents

What the tools are, their execution boundaries and how to run them: [README](README.md).

## Claims about a lamp's effects

1. A result names its layer: effect code, engine and timing, colour and output, sound, or the operator's eye.
   A result for one layer is never written as a result for the lamp.
2. The original code is the reference for effect code. For everything else the reference is the real lamp running
   the original firmware, side by side. A lamp or tap measurement is no acceptance of effect code.
3. A black frame is neither a failure nor a pass, and neither is a lit one. The original's frame for the same
   clock, random numbers and sound decides.
4. A check proves something only if a planted error makes it fail. This holds for a check an agent wrote and
   scored itself too. Say how many planted errors it caught.
5. A failing verdict is never overruled by an explanation. Fix the code or fix the check.
6. A change to effect code re-runs the comparison with the original before it is released.
7. A cleanup does not delete a build, a recording or a tool that a written claim rests on, unless the claim is
   marked as resting on something that no longer exists.

"Done" for a lamp is read from the ledger in that lamp's firmware repository; it is not written by hand.
