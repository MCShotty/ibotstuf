import unittest

from ibot.reference.pass_dispatch import dispatch_passes


class PassDispatchTest(unittest.TestCase):
    def test_constructor_schedule_and_optional_vectorizer(self):
        result = dispatch_passes(lambda *_: None)
        self.assertEqual([s.name for s in result.calls], [
            "RemoveNops", "NormalizeCFG", "IndirectCallPromotion", "AngelFireInliner", "IBTMispredictOpt",
            "ReorderBasicBlocks", "AngelFireFalseDepBreaker", "SplitFunctions", "ReorderFunctions",
            "FixupBranches", "NormalizeCFG", "AngelFireTPause", "AlignerPass",
        ])
        opted_in = dispatch_passes(lambda *_: None, {"DoVect": 0x100})
        self.assertEqual(opted_in.calls[1].name, "AngelFireVect")

    def test_shared_data_gate_and_later_settings_reads(self):
        settings = {"DoReorderData": 1}
        seen = []

        def run(site, relativizer):
            seen.append((site.name, relativizer))
            if site.name == "IndirectCallPromotion":
                settings["StaticBT"] = 0x102
            elif site.name == "NormalizeCFG":
                settings["DoNormalizeCFG"] = 0
            elif site.name == "AngelFireMAPAdder":
                settings["DoReorderData"] = 0
                return "supplied failure"
            return None

        result = dispatch_passes(run, settings, initial_relativizer=0x99)
        names = [s.name for s in result.calls]
        self.assertEqual(names.count("NormalizeCFG"), 1)
        self.assertEqual(names[names.index("AngelFireMAPAdder") + 1], "ReorderData")
        self.assertEqual([s.name for s in result.errors], ["AngelFireMAPAdder"])
        self.assertEqual(result.messages, ())
        self.assertIn(("AngelFireSerialize", 0), seen)
        self.assertEqual(result.relativizer, 0)
