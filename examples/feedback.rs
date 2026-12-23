//! The feedback loop: what a human changed becomes a lesson a human approves.
//!
//! Run: `cargo run -p reede --example feedback`
//!
//! 1. capture  - a person edits drafts before sending; each changed section
//!    becomes one signal, and an untouched draft becomes none;
//! 2. judge    - `run_reduction_tick` turns signals into judgements that name
//!    the exact signals they came from;
//! 3. propose  - `LessonProposer` waits for repeated failures, then proposes
//!    one lesson;
//! 4. check    - the corrected drafts are a golden set, and the agent is replayed
//!    against it with and without the lesson;
//! 5. approve  - applying the lesson is refused until a named person approves it;
//! 6. reuse    - the next draft follows the lesson and needs no edit.
//!
//! The agent is a hard-coded stand-in, not a model, and the reviewer's edits and
//! approval are scripted. This shows how the pieces fit together; it is not
//! evidence that a lesson improves a real model. The stores are in-memory, so
//! nothing survives the process. No network, no files.

use async_trait::async_trait;
use reede::consumer::{
    failure_evidence, ConsumerStore, InMemoryConsumerStore, LessonDelta, LessonProposer,
};
use reede::correction::{correction_signals_with_context, sectioned_diff, CorrectionSignalContext};
use reede::error::ReedeError;
use reede::golden::{
    evaluate_promotion, CandidateRunner, EvalHarness, GoldenCase, GoldenStore, InMemoryGoldenStore,
    PromoteVerdict,
};
use reede::producer::InMemoryWatermarkStore;
use reede::reducer::{
    diff_capture_rule, interim_dimensions, run_reduction_tick, InMemoryJudgementStore,
    JudgementStore, MappingReducer, ReductionBinding, INTERIM_ACCURACY_DIMENSION,
    INTERIM_RUBRIC_VERSION,
};
use reede::signal::{InMemorySignalStore, Signal, SignalStore};
use reede::subject::{ArtifactKind, Subject};
use std::process::exit;
use uuid::Uuid;

const TENANT: &str = "tenant-example";
const AGENT: &str = "support-writer";
const CAPABILITY: &str = "refund-replies";
const REVIEWER: &str = "reviewer@example.com";

const WRONG: &str = "Your refund arrives within 24 hours.";
const RIGHT: &str = "Your refund arrives within 5 to 10 business days.";

/// Stand-in for the agent. A real host would put `lessons` into the prompt; this
/// one switches its refund sentence when a lesson contains the corrected wording.
fn draft_reply(customer: &str, lessons: &[String]) -> String {
    let refund = if lessons.iter().any(|lesson| lesson.contains(RIGHT)) {
        RIGHT
    } else {
        WRONG
    };
    format!("## Greeting\nHello {customer}, we received your return.\n\n## Refund\n{refund}\n")
}

/// Runs the agent with a fixed set of lessons, so the harness can replay it.
struct AgentWith(Vec<String>);

#[async_trait]
impl CandidateRunner for AgentWith {
    async fn run(&self, input: &str) -> Result<String, ReedeError> {
        Ok(draft_reply(input, &self.0))
    }
}

/// One correction signal per section the human changed between `draft` and `sent`.
fn edit_signals(subject: &Subject, draft: &str, sent: &str) -> Vec<Signal> {
    let run_id = Uuid::new_v4().to_string();
    correction_signals_with_context(
        CorrectionSignalContext {
            tenant_id: TENANT,
            subject_id: &subject.id,
            agent_id: AGENT,
            capability: CAPABILITY,
            source_version: "1",
            run_id: &run_id,
            role: "refund-replies/draft",
        },
        &sectioned_diff(draft, sent),
    )
}

/// Counts checks whose outcome was not the expected one.
struct Tally(u32);

impl Tally {
    fn expect(&mut self, label: &str, ok: bool) {
        if ok {
            println!("  ok    {label}");
        } else {
            println!("  FAIL  {label}");
            self.0 += 1;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), ReedeError> {
    let mut tally = Tally(0);
    let signals = InMemorySignalStore::new();
    let judgements = InMemoryJudgementStore::new();
    let golden = InMemoryGoldenStore::new();
    let lessons = InMemoryConsumerStore::new();

    println!("1. Capture what the reviewer changed");
    let mut subjects = Vec::new();
    for customer in ["Ada", "Ben", "Cleo"] {
        let draft = draft_reply(customer, &[]);
        let sent = draft.replace(WRONG, RIGHT);
        let subject = Subject::mint(TENANT, ArtifactKind::Email);
        let edits = edit_signals(&subject, &draft, &sent);
        tally.expect(
            &format!("{customer}: 2 sections, 1 edited, 1 signal"),
            edits.len() == 1,
        );
        for signal in edits {
            // Delivered twice on purpose: the idempotency key keeps one row.
            signals.append(signal.clone()).await?;
            signals.append(signal).await?;
        }
        let case = GoldenCase::promote(
            TENANT,
            AGENT,
            CAPABILITY,
            INTERIM_ACCURACY_DIMENSION,
            customer,
            draft,
            sent,
        );
        golden
            .add_case(TENANT, AGENT, CAPABILITY, INTERIM_RUBRIC_VERSION, &case)
            .await?;
        subjects.push(subject);
    }
    println!("         - {WRONG}\n         + {RIGHT}");

    println!("\n2. Turn signals into judgements");
    let binding = ReductionBinding {
        tenant_id: TENANT.to_string(),
        agent_id: AGENT.to_string(),
        capability: CAPABILITY.to_string(),
        rubric_version: INTERIM_RUBRIC_VERSION.to_string(),
        dimensions: interim_dimensions(),
    };
    let reducer = MappingReducer::new(vec![diff_capture_rule(INTERIM_ACCURACY_DIMENSION)]);
    let outcome = run_reduction_tick(
        &signals,
        &judgements,
        &InMemoryWatermarkStore::new(),
        &reducer,
        &binding,
        chrono::Utc::now(),
    )
    .await?;
    tally.expect(
        "6 deliveries were stored as 3 signals",
        outcome.signals_read == 3,
    );
    let mut failures = Vec::new();
    for subject in &subjects {
        let evidence = signals.by_subject(TENANT, &subject.id).await?;
        let judged = judgements.by_subject(TENANT, &subject.id).await?;
        tally.expect(
            "a weak-accuracy judgement names its source signal",
            judged.len() == 1
                && judged[0].is_negative()
                && judged[0].source_signal_ids == [evidence[0].id.clone()],
        );
        failures.extend(failure_evidence(&judged, &evidence));
    }

    println!("\n3. Propose a lesson after three failures");
    let proposer = LessonProposer::new(3);
    tally.expect(
        "two failures propose nothing",
        proposer
            .consider(TENANT, AGENT, CAPABILITY, &failures[..2], &[])
            .is_empty(),
    );
    let proposals = proposer.consider(TENANT, AGENT, CAPABILITY, &failures, &[]);
    tally.expect("three failures propose one lesson", proposals.len() == 1);
    let Some(lesson) = proposals.first() else {
        eprintln!("\nFAIL: no lesson was proposed");
        exit(1);
    };
    lessons.propose_delta(lesson).await?;
    println!("         {}", lesson.proposed_instruction);

    println!("\n4. Replay the corrected drafts");
    let set = golden
        .latest(TENANT, AGENT, CAPABILITY)
        .await?
        .expect("three cases were added above");
    let harness = EvalHarness::new();
    let with_lesson = vec![lesson.proposed_instruction.clone()];
    for (label, agent, expected) in [
        (
            "without the lesson",
            AgentWith(vec![]),
            PromoteVerdict::Block,
        ),
        (
            "with the lesson",
            AgentWith(with_lesson),
            PromoteVerdict::Allow,
        ),
    ] {
        let report = harness.evaluate_with(&agent, &set).await?;
        tally.expect(
            &format!("{label}: {}/{} pass", report.passed, report.total),
            evaluate_promotion(&report, 1.0) == expected,
        );
    }

    println!("\n5. A person decides");
    tally.expect(
        "applying before approval is refused",
        lessons.apply_delta(TENANT, &lesson.id).await.is_err(),
    );
    lessons.approve_delta(TENANT, &lesson.id, REVIEWER).await?;
    let pending: Vec<LessonDelta> = lessons.pending_deltas(TENANT, AGENT, CAPABILITY).await?;
    tally.expect(
        &format!("the approval records {REVIEWER}"),
        pending[0].approved_by.as_deref() == Some(REVIEWER),
    );
    let version = lessons.apply_delta(TENANT, &lesson.id).await?;
    tally.expect("the approved lesson is applied as version 1", version == 1);

    println!("\n6. The next draft");
    let applied: Vec<String> = lessons
        .applied_deltas(TENANT, AGENT, CAPABILITY)
        .await?
        .into_iter()
        .map(|lesson| lesson.instruction)
        .collect();
    let draft = draft_reply("Dora", &applied);
    tally.expect("it uses the corrected wording", draft.contains(RIGHT));
    let subject = Subject::mint(TENANT, ArtifactKind::Email);
    tally.expect(
        "sent unedited, it produces no signal",
        edit_signals(&subject, &draft, &draft).is_empty(),
    );

    if tally.0 > 0 {
        eprintln!("\nFAIL: {} check(s) had an unexpected outcome", tally.0);
        exit(1);
    }
    println!("\nOK: three edits became one approved lesson.");
    Ok(())
}
