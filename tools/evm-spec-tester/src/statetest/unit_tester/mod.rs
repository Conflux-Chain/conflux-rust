mod post_transact;
mod pre_transact;

use self::post_transact::is_unsupport_reason;

use super::{
    error::{TestError, TestErrorKind},
    utils::extract_155_chain_id_from_raw_tx,
};
use alloy_rpc_types_trace::geth::GethTrace;
use cfx_config::Configuration;
use cfx_execute_helper::{observer::Observer, tx_outcome::geth_traces};
use cfx_executor::{
    executive::{ExecutionOutcome, ExecutiveContext, TransactOptions},
    machine::{Machine, VmEngine},
    state::State,
};
use cfx_vm_types::Env;
use cfxcore::verification::VerificationConfig;
use eest_types::{SpecId, SpecName, StateTest, StateTestUnit};
use geth_tracer::TxExecContext;
use primitives::SignedTransaction;
use std::sync::Arc;

pub struct UnitTester {
    path: String,
    name: String,
    unit: StateTestUnit,
    config: Arc<Configuration>,
    print_trace: bool,
    vm_engine: VmEngine,
}

impl UnitTester {
    pub fn new(
        path: &String, name: String, unit: StateTestUnit,
        config: Arc<Configuration>, print_trace: bool, vm_engine: VmEngine,
    ) -> Self {
        UnitTester {
            path: path.clone(),
            name,
            unit,
            config,
            print_trace,
            vm_engine,
        }
    }

    fn err(&self, kind: TestErrorKind) -> TestError {
        TestError {
            name: self.name.clone(),
            path: self.path.clone(),
            kind,
        }
    }

    pub fn run(&self, matches: Option<&str>) -> Result<usize, TestError> {
        if !matches.map_or(true, |pat| {
            format!("{}::{}", &self.path, &self.name).contains(pat)
        }) {
            return Ok(0);
        }

        if matches.is_some() {
            info!("Running TestUnit: {}", self.name);
        } else {
            trace!("Running TestUnit: {}", self.name);
        }

        let Some((spec, tests)) = pick_spec(self.unit.post.iter()) else {
            return Ok(0);
        };

        let (machine, verification) = pre_transact::make_machine_verify_conf(
            self.config.clone(),
            spec,
            self.vm_engine,
        );

        let mut transact_cnt = 0;
        // running each test
        for single_test in tests.iter() {
            if is_unsupport_reason(&single_test.expect_exception) {
                continue;
            }
            if matches.is_some() {
                info!("Running item with spec {:?}", spec);
            }
            self.execute_single_test(
                single_test,
                machine.clone(),
                &verification,
            )?;
            transact_cnt += 1;
        }

        Ok(transact_cnt)
    }

    fn execute_single_test(
        &self, test: &StateTest, machine: Arc<Machine>,
        verification: &VerificationConfig,
    ) -> Result<(), TestError> {
        let mut state = pre_transact::make_state(&self.unit.pre);

        let Some(tx) = pre_transact::make_tx(
            &self.unit.transaction,
            &test.indexes,
            self.unit.config.chainid,
            extract_155_chain_id_from_raw_tx(&test.txbytes).is_none(),
        ) else {
            return Ok(());
        };

        pre_transact::check_tx_bytes(
            test.txbytes.as_ref().map(|x| &x.0[..]),
            &tx,
        )
        .map_err(|kind| self.err(kind))?;

        let env = pre_transact::make_block_env(
            &machine,
            &self.unit.env,
            self.unit.config.chainid,
            tx.hash(),
        );

        if let Err(e) =
            pre_transact::check_tx_common(&machine, &env, &tx, verification)
        {
            return post_transact::process_consensus_check_fail(
                e,
                test.expect_exception.as_ref(),
            )
            .map_err(|kind| self.err(kind));
        }

        let trace = self.print_trace;
        let maybe_machine = if trace { Some(machine.clone()) } else { None };
        let maybe_tx_exec_context = if trace {
            Some(TxExecContext {
                tx_gas_limit: tx.gas_limit().as_u64(),
                block_height: env.epoch_height,
                block_number: env.number,
            })
        } else {
            None
        };

        let transact_options = pre_transact::make_transact_options(
            true,
            trace,
            maybe_machine,
            maybe_tx_exec_context,
        );

        let outcome =
            self.transact(&machine, &env, &mut state, &tx, transact_options);

        if trace {
            if let Some(geth_traces) = geth_traces(&outcome) {
                match geth_traces {
                    GethTrace::Default(v) => {
                        for log in &v.struct_logs {
                            trace!(
                                "{}",
                                serde_json::to_string(log)
                                    .expect("struct log must be serializable")
                            );
                        }
                    }
                    _ => {}
                }
            } else {
                trace!("No geth traces found");
            }
        }

        let maybe_executed = post_transact::extract_executed(
            outcome,
            test.expect_exception.as_ref(),
        )
        .map_err(|kind| self.err(kind))?;

        if let Some(ref executed) = maybe_executed {
            post_transact::distribute_tx_fee_to_miner(
                &mut state,
                &executed,
                &env.author,
            );
        }

        let gas_used = maybe_executed
            .as_ref()
            .map(|e| e.gas_used)
            .unwrap_or_default();
        post_transact::check_execution_outcome(
            &tx,
            &state,
            &self.unit,
            &test.state,
            gas_used,
        )
        .map_err(|kind| self.err(kind))?;

        Ok(())
    }

    fn transact(
        &self, machine: &Machine, env: &Env, state: &mut State,
        transaction: &SignedTransaction, options: TransactOptions<Observer>,
    ) -> ExecutionOutcome {
        let spec = machine.spec(env.number, env.epoch_height);

        let evm = ExecutiveContext::new(state, env, &machine, &spec);
        let outcome = evm.transact(transaction, options).expect("db error");
        state.update_state_post_tx_execution(false);
        outcome
    }
}

fn pick_spec<'a, T>(
    specs: impl Iterator<Item = (&'a SpecName, &'a T)>,
) -> Option<(&'a SpecName, &'a T)> {
    specs
        .filter_map(|spec| {
            let spec_id = spec.0.to_spec_id();
            if spec_id <= SpecId::OSAKA {
                Some((spec, spec_id))
            } else {
                None
            }
        })
        .fold(None, |acc, (spec, spec_id)| match acc {
            Some((_, old_spec_id)) if spec_id > old_spec_id => {
                Some((spec, spec_id))
            }
            Some((old_spec, old_spec_id)) if spec_id == old_spec_id => {
                warn!(
                    "Duplicate spec with the same id: {:?} {:?}",
                    old_spec.0, spec.0
                );
                acc
            }
            Some(_) => acc,
            None => Some((spec, spec_id)),
        })
        .map(|(spec, _)| spec)
}
