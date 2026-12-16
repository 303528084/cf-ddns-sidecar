---------------------------- MODULE AdGuardRewriteSync -----------------------------
(***********************************************************************************)
(* Model of the ReplaceRewrites method in dns/adguard.go.                         *)
(*                                                                                 *)
(* AdGuard Home's rewrite table is shared with the user's own entries.  A sync    *)
(* is given `want`: a domain in DOMAIN want is claimed by this app, and want[d]   *)
(* is the set of answers that must be enabled for d (empty = "no records for d"). *)
(* ReplaceRewrites (dns/adguard.go lines 192-257):                                *)
(*   1. list() once into a listing (here `table0`);                               *)
(*   2. delete  every listed entry of a claimed domain that is disabled or whose  *)
(*      answer is not in want[d] (lines 219-232);                                 *)
(*   3. add     every wanted answer that the listing did not show as enabled     *)
(*      (lines 234-255).                                                          *)
(* Entries of a domain not in DOMAIN want are never touched.                     *)
(*                                                                                 *)
(* table[d, a] is the state of one (domain, answer) pair on AdGuard Home:          *)
(* "absent", "enabled", or "disabled".  table0 is the listing returned by the     *)
(* first list() call; a step of the two loops is one TLA+ step.                   *)
(***********************************************************************************)
EXTENDS FiniteSets, TLC

CONSTANTS Domains, Answers

Entry == {"absent", "enabled", "disabled"}

VARIABLES table, table0, want, phase

vars == <<table, table0, want, phase>>

Managed(d) == d \in DOMAIN want

(* have[d][a] in the code: the listing showed an enabled entry for (d, a). *)
WasEnabled(d, a) == table0[d, a] = "enabled"

(* An entry the delete loop removes (dns/adguard.go:219-232):
   claimed domain, and either disabled or an answer outside want[d]. *)
Deletable(d, a) ==
    /\ Managed(d)
    /\ ~(table0[d, a] = "enabled" /\ a \in want[d])
    /\ table[d, a] # "absent"

(* An entry the add loop adds (dns/adguard.go:234-255):
   wanted answer that the listing did not show as enabled, and not enabled now. *)
Addable(d, a) ==
    /\ Managed(d)
    /\ a \in want[d]
    /\ ~WasEnabled(d, a)
    /\ table[d, a] # "enabled"

Init ==
    /\ table \in [Domains \X Answers -> Entry]
    /\ table0 = table
    /\ \E M \in SUBSET Domains : want \in [M -> SUBSET Answers]
    /\ phase = "delete"

DeleteStep ==
    /\ phase = "delete"
    /\ \/ \E d \in Domains, a \in Answers :
            Deletable(d, a)
            /\ table' = [table EXCEPT ![d, a] = "absent"]
            /\ phase' = "delete"
       \/ (~(\E d \in Domains, a \in Answers : Deletable(d, a)))
            /\ table' = table
            /\ phase' = "add"
    /\ UNCHANGED <<table0, want>>

AddStep ==
    /\ phase = "add"
    /\ \/ \E d \in Domains, a \in Answers :
            Addable(d, a)
            /\ table' = [table EXCEPT ![d, a] = "enabled"]
            /\ phase' = "add"
       \/ (~(\E d \in Domains, a \in Answers : Addable(d, a)))
            /\ table' = table
            /\ phase' = "done"
    /\ UNCHANGED <<table0, want>>

Done ==
    /\ phase = "done"
    /\ UNCHANGED vars

Next == DeleteStep \/ AddStep \/ Done

Spec == Init /\ [][Next]_vars

(* 1. Entries of a domain this sync does not claim are never changed. *)
OutsidersUntouched ==
    \A d \in Domains, a \in Answers :
        d \notin DOMAIN want => table[d, a] = table0[d, a]

(* 2. An answer that was already enabled and is wanted stays enabled. *)
WantedStayEnabled ==
    \A d \in DOMAIN want : \A a \in want[d] :
        table0[d, a] = "enabled" => table[d, a] = "enabled"

(* 3. When the sync is done, each claimed domain has exactly the wanted answers
   enabled (and nothing else). *)
SyncComplete ==
    phase = "done" =>
        \A d \in DOMAIN want : \A a \in Answers :
            (table[d, a] = "enabled") <=> (a \in want[d])

(* Finding F1 (checked by NoEmptyWindow.cfg, expected to fail on the current code):
   a claimed domain that has at least one enabled answer in the listing and wants
   at least one answer never drops to zero enabled answers during the sync. *)
NoEmptyWindow ==
    \A d \in DOMAIN want :
        (want[d] # {} /\ (\E a \in Answers : table0[d, a] = "enabled"))
            => (\E a \in Answers : table[d, a] = "enabled")

=============================================================================
