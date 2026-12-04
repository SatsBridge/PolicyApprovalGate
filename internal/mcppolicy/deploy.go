package mcppolicy

// zeroAddress is the target of the only call of a deployment.
const zeroAddress = "0x0000000000000000000000000000000000000000"

// deployVault signs and pays an operation that only deploys the Safe: one call
// to the zero address with no value and no data. It moves nothing, so the
// recipient, asset and balance rules do not apply to it; the fee, the budgets
// and the gas caps do. The server checks that the operation carries the
// factory of a Safe that has no code yet.
func (c *Config) deployVault(tool Tool, calls []CallFact, s Snapshot) Result {
	cost, res, done := c.batchFee(toolDeployVault, tool, s)
	if done {
		return res
	}
	if missing := s.missingDeploymentField(calls); missing != "" {
		return withCost(snapshotMissing(missing), cost)
	}
	if !isDeployment(calls) {
		return withCost(invariantDeny("not_a_deployment", "the operation does more than deploy the Safe"), cost)
	}
	if res, ok := c.EVM.checkGas(s.EVM.Gas); !ok {
		return withCost(res, cost)
	}
	return withCost(allow("the deployment and its fee are within the limits"), cost)
}

func isDeployment(calls []CallFact) bool {
	return len(calls) == 1 && calls[0].Class == classNative && calls[0].To == zeroAddress && calls[0].Value == "0"
}

func (s Snapshot) missingDeploymentField(calls []CallFact) string {
	e := s.EVM
	switch {
	case e == nil:
		return "evm"
	case e.Safe == nil || !isAddress(*e.Safe):
		return "evm.safe"
	case e.Operation == nil || !isOperation(*e.Operation):
		return "evm.operation"
	case len(calls) == 0:
		return "evm.calls"
	}
	return missingGasField(e.Gas)
}
