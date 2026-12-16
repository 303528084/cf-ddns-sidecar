// Plain-English view for the statechart skill: which phase of the two loops the
// sync is in, and which answers the claimed domain currently has enabled.
// (The view only reads the TLC state values; it contains no TLA+ logic.)
export const title = "AdGuard rewrite sync: delete loop, then add loop";

// statechart passes a TLA+ function as an object whose keys are the stringified
// tuple keys, e.g. {"{\"1\":\"d1\",\"2\":\"a1\"}": "enabled"}.
const entries = (tbl) => {
  if (!tbl || typeof tbl !== "object") return [];
  return Object.entries(tbl).map(([k, state]) => {
    let key = [];
    try {
      const parsed = JSON.parse(k);
      key = parsed && typeof parsed === "object" ? Object.values(parsed) : [];
    } catch {
      key = [];
    }
    return { domain: key[0], answer: key[1], state };
  });
};

const enabledAnswers = (vars) => {
  const on = entries(vars.table)
    .filter((e) => e.state === "enabled")
    .map((e) => e.answer)
    .sort();
  return on.length ? on.join("+") : "no answer";
};

export const state = (vars) => ({
  Step: vars.phase === "delete" ? "delete loop" : vars.phase === "add" ? "add loop" : "done",
  Enabled: enabledAnswers(vars),
});

export const step = (action) => {
  if (action === "DeleteStep") return "deletes an entry / moves on";
  if (action === "AddStep") return "adds a wanted answer / finishes";
  return "stays done";
};
