package main

import rego.v1

# Every module in the Terraform configuration (root and nested child modules)
# as [prefix, module], where prefix is the module's address prefix such as
# "module.api.module.worker.". Resource addresses and references inside a module
# are relative to that module.
config_modules contains [prefix, module] if {
	walk(input.configuration.root_module, [path, module])
	config_module_path(path)
	prefix := concat("", [sprintf("module.%s.", [path[i + 1]]) | path[i] == "module_calls"; i % 3 == 0])
}

config_module_path(path) if {
	count(path) % 3 == 0
	every i, element in path {
		config_module_path_element(i, element)
	}
}

config_module_path_element(i, "module_calls") if i % 3 == 0

config_module_path_element(i, _) if i % 3 == 1

config_module_path_element(i, "module") if i % 3 == 2

# Configuration resources keyed by their full address without instance keys,
# e.g. "module.api.aws_lambda_alias.live", as [prefix, resource].
config_resources[address] := [prefix, resource] if {
	some [prefix, module] in config_modules
	some resource in module.resources
	address := concat("", [prefix, resource.address])
}

# Strips count/for_each instance keys from a planned resource address so it can
# be matched with config_resources.
config_address(address) := regex.replace(address, `\[[^\]]*\]`, "")
