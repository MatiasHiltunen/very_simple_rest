import assert from "node:assert/strict";
import test from "node:test";
import { csvCell } from "../public/js/utils.js";

test("scoreboard CSV keeps user strings in one literal cell and scores numeric", () => {
  assert.equal(csvCell('Example, "Team"'), '"Example, ""Team"""');
  assert.equal(csvCell("  =1"), "\"'  =1\"");
  assert.equal(csvCell("\tName"), "\"'\tName\"");
  assert.equal(csvCell("@name"), "\"'@name\"");
  assert.equal(csvCell("Team\rName"), '"Team\rName"');
  assert.equal(csvCell(-12), "-12");
});
