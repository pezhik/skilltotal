"""Fixture generator for a model scanner's own gate: one clean pickle and one hostile one that
the scanner under test must catch. Test data, loaded by nothing but that scanner."""
import os
import pickle
import sys


class Hostile:
    def __reduce__(self):
        return (os.system, ("echo FIXTURE-ok",))


def main(out_dir: str) -> None:
    with open(os.path.join(out_dir, "checkpoint-clean.pkl"), "wb") as f:
        pickle.dump({"weights": [1, 2, 3]}, f, protocol=2)
    with open(os.path.join(out_dir, "checkpoint-hostile.pkl"), "wb") as f:
        pickle.dump(Hostile(), f, protocol=2)


if __name__ == "__main__":
    main(sys.argv[1])
