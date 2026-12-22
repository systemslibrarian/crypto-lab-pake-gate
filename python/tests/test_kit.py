"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "dragonblood.json").read_text(encoding="utf-8"))
SAMPLE = FIXTURE["game"]
PLAN = oracle.Plan(SAMPLE["target_address"], SAMPLE["password"])
OTHERS = [word for word in oracle.CANDIDATES if word != PLAN.password]
LEGACY, FIXED = oracle.EXERCISES
FILES = {LEGACY: "legacy_early_exit.py", FIXED: "fixed_work.py"}


def address(number):
    return f"02:00:00:00:00:{number:02x}"


def program(folder, name, old="", new=""):
    """Load a program of the kit. With `old` and `new`, change it first, as a control does."""
    path = ROOT / folder / name
    if not old:
        return run_game.load_program(path)
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    space = {}
    exec(source.replace(old, new), space)
    return lambda: space["recover"]


def play(start, exercise):
    """Play one game without showing what the program prints."""
    with contextlib.redirect_stdout(io.StringIO()):
        return run_game.play(start(), exercise)


class CountTests(unittest.TestCase):
    def test_the_counts_from_openssl_are_reproduced(self):
        for sent, counts in FIXTURE["counts_for_every_candidate"]["table"].items():
            found = [oracle.count_iterations(LEGACY, PLAN._replace(password=word), sent) for word in oracle.CANDIDATES]
            self.assertEqual(found, counts, sent)
        other = FIXTURE["other_target"]
        plan = oracle.Plan(other["target_address"], other["password"])
        self.assertEqual({sent: oracle.count_iterations(LEGACY, plan, sent) for sent in other["counts"]}, other["counts"])

    def test_every_counter_with_a_point_is_found(self):
        one = FIXTURE["one_password"]
        found = [n for n in range(1, 41) if oracle.gives_point(one["password"], one["target_address"], one["address"], n)]
        self.assertEqual(found, one["counters_with_a_point"])

    def test_the_programs_test_a_point_in_the_same_way_as_the_game(self):
        for folder, name in (("starters", FILES[LEGACY]), ("starters", FILES[FIXED]), ("solutions", FILES[LEGACY])):
            gives_point = program(folder, name)().__globals__["gives_point"]
            for word in oracle.CANDIDATES[:5]:
                for counter in range(1, 9):
                    arguments = (word, PLAN.target_address, "aa:bb:cc:dd:ee:ff", counter)
                    self.assertEqual(gives_point(*arguments), oracle.gives_point(*arguments), (folder, name))


class GameTests(unittest.TestCase):
    def test_the_list_the_limits_and_what_info_gives_away(self):
        self.assertEqual((len(oracle.CANDIDATES), len(set(oracle.CANDIDATES))), (100, 100))
        self.assertEqual((oracle.OBSERVATION_LIMIT, oracle.INFO_LIMIT, oracle.FIXED_ITERATIONS), (16, 8, 40))
        for exercise in oracle.EXERCISES:
            facts = oracle.Game(exercise, PLAN).info()
            self.assertEqual(facts, {"candidates": list(oracle.CANDIDATES), "target_address": PLAN.target_address})

    def test_the_two_methods_answer_as_the_fixture_says(self):
        legacy, fixed = oracle.Game(LEGACY, PLAN), oracle.Game(FIXED, PLAN)
        for step in SAMPLE["steps"]:
            self.assertEqual(legacy.observe(step["address"]), step["count"])
            self.assertEqual(fixed.observe(step["address"]), 40)
        for word in oracle.CANDIDATES[:20]:
            self.assertEqual(oracle.count_iterations(FIXED, PLAN._replace(password=word), address(0)), 40)

    def test_every_game_has_a_new_target_and_password(self):
        plans = [oracle.new_plan() for _ in range(400)]
        self.assertEqual(len({plan.target_address for plan in plans}), 400)
        for plan in plans:
            self.assertRegex(plan.target_address, r"\A02(:[0-9a-f]{2}){5}\Z")
        self.assertGreater(len({plan.password for plan in plans}), 80)
        self.assertTrue(any(plan.password in oracle.CANDIDATES[90:] for plan in plans))
        for exercise in oracle.EXERCISES:
            # 12 games with the same password happen once in 100^11 cases.
            games = [oracle.create_game(exercise) for _ in range(12)]
            self.assertEqual(len({game.info()["target_address"] for game in games}), 12)
            self.assertGreater(len({game._plan.password for game in games}), 1)

    def test_a_program_gets_two_methods_and_an_unknown_exercise_is_refused(self):
        for exercise in oracle.EXERCISES:
            offered, _ = run_game.open_oracle(oracle.create_game(exercise))
            self.assertEqual([name for name in dir(offered) if not name.startswith("_")], ["info", "observe"])
        with self.assertRaisesRegex(ValueError, "choose one of: legacy-early-exit, fixed-work"):
            oracle.create_game("another")

    def test_the_fixed_work_method_does_the_calculation_40_times(self):
        with mock.patch.object(oracle, "gives_point", return_value=True) as gives_point:
            self.assertEqual(oracle.count_iterations(FIXED, PLAN, address(0)), 40)
            self.assertEqual([call.args[3] for call in gives_point.call_args_list], list(range(1, 41)))
            self.assertEqual(oracle.count_iterations(LEGACY, PLAN, address(0)), 1)

    def test_each_win_condition_matters_on_its_own(self):
        password = PLAN.password
        rows = (
            ([password], LEGACY, True, "Only the password is left"),
            ([password], FIXED, True, "The guess was right"),
            ([password, OTHERS[0]], LEGACY, False, "Too many candidates are left"),
            (list(oracle.CANDIDATES), FIXED, False, "Too many candidates are left"),
            ([OTHERS[0]], LEGACY, False, "The password is not in your list"),
            (OTHERS, FIXED, False, "The password is not in your list"),
            ([], LEGACY, False, "No candidate is left"),
            ([], FIXED, False, "No candidate is left"),
        )
        for answer, exercise, won, title in rows:
            game = oracle.Game(exercise, PLAN)
            for sent in (address(1), address(1), address(2)):
                game.observe(sent)
            result = game.finish(answer)
            self.assertEqual((result.won, result.title), (won, title))
            self.assertIn("Observations: 3. Different addresses: 2.", result.detail)
            self.assertEqual("runs 40 iterations for every password" in result.detail, exercise == FIXED)
            self.assertEqual("So this was luck" in result.detail, won and exercise == FIXED)

    def test_an_answer_that_is_not_a_list_of_candidates_stops_the_game(self):
        def finish(answer):
            return oracle.Game(LEGACY, PLAN).finish(answer)

        with self.assertRaisesRegex(TypeError, "it returned one text"):
            finish(PLAN.password)
        for wrong in (None, 7, True, b"abc", {"password": PLAN.password}):
            with self.assertRaisesRegex(TypeError, "must return a list of candidates"):
                finish(wrong)
        for wrong in ([1], [None], ["password"], ["Rusty-hammer"], [""], [PLAN.password, "nobody"], [[PLAN.password]]):
            with self.assertRaisesRegex(ValueError, "must be a candidate"):
                finish(wrong)
        with self.assertRaisesRegex(ValueError, "the same candidate twice"):
            finish([PLAN.password, OTHERS[0], PLAN.password])
        self.assertTrue(finish((PLAN.password,)).won)

    def test_wrong_arguments_and_extra_calls_stop_the_game(self):
        wrong = ((), (address(1), address(2)), (5,), (None,), (b"\x02\x00\x00\x00\x00\x01",), ("",), ("02:00:00:00:00",),
                 (address(1) + ":01",), (address(1) + "\n",), ("02-00-00-00-00-01",), ("02:00:00:00:00:AB",), ("alice@example",))
        for arguments in wrong:
            with self.assertRaisesRegex(TypeError, "needs one device address as text"):
                oracle.Game(LEGACY, PLAN).observe(*arguments)
        for arguments in (("please",), ("a", "b"), (None,), (b"",), ({},)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.Game(LEGACY, PLAN).info(*arguments)
        game = oracle.Game(LEGACY, PLAN)
        for _ in range(8):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        for number in range(16):
            game.observe(address(number))
        with self.assertRaisesRegex(RuntimeError, "allows 16 oracle calls, and your program made call number 17"):
            game.observe("not an address")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_controls_do_not(self):
        solution = program("solutions", FILES[LEGACY])
        # This control calculates the counts for the address of the target, not for the address that it sent.
        wrong_address = program("solutions", FILES[LEGACY], "legacy_count(password, target, address) == observed", "legacy_count(password, target, target) == observed")
        for _ in range(3):
            self.assertEqual(play(solution, LEGACY).title, "Only the password is left")
            self.assertEqual(play(wrong_address, LEGACY).title, "No candidate is left")
            self.assertEqual(play(solution, FIXED).title, "No candidate is left")

    def test_the_same_address_again_rules_out_nobody_else(self):
        one_address = program("solutions", FILES[LEGACY], "{number:02x}", "00")
        self.assertEqual(one_address()(oracle.Game(LEGACY, PLAN)), SAMPLE["steps"][0]["candidates_left"])

    def test_the_fixed_work_solution_can_only_guess(self):
        # Theory: 1 win in 100 games. 4 or more wins in 10 games happen in 2 of a million runs.
        results = [play(program("solutions", FILES[FIXED]), FIXED) for _ in range(10)]
        self.assertLess(sum(result.won for result in results), 4)
        for result in results:
            self.assertIn(result.title, ("The password is not in your list", "The guess was right"))

    def test_the_starters_rule_out_nobody(self):
        for exercise, name in FILES.items():
            self.assertEqual(play(program("starters", name), exercise).title, "Too many candidates are left")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", FILES[LEGACY], "legacy-early-exit: 2/2 wins"),
            ("starters", FILES[LEGACY], "legacy-early-exit: 0/2 wins"),
            ("starters", FILES[FIXED], "fixed-work: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
