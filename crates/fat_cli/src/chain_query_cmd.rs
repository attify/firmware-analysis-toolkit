use std::error::Error;
use std::path::Path;

use crate::report::Report;

type DynResult<T> = Result<T, Box<dyn Error>>;

pub fn run(fixture: Option<&Path>, goal: &str, json: bool) -> DynResult<()> {
    let fixture_path = fixture.ok_or("chain query currently requires --fixture")?;
    let result = fat_query::eval::evaluate_chain_fixture(fixture_path, goal)
        .map_err(|e| format!("chain query failed: {e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }

    let mut view = Report::new("Chain query");
    let palette = view.palette();
    view.kv("Goal", palette.accent(&result.goal));
    if result.steps.is_empty() {
        view.empty("No path steps connect the source and sink for this goal.");
        println!("{}", view.finish());
        return Ok(());
    }

    view.section("Steps");
    let rows = result
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| vec![palette.muted((index + 1).to_string()), palette.info(step)])
        .collect::<Vec<_>>();
    view.table(&["Step", "Node"], &rows);
    println!("{}", view.finish());
    Ok(())
}
