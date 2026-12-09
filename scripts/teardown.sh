#!/usr/bin/env bash
# FinOps Cost Control: Delete the lab resource group after capturing evidence
set -euo pipefail

RG="${1:-rg-sentinel-linux-lab}"
echo "Deleting Azure Resource Group '${RG}' to stop all billing..."
az group delete --name "$RG" --yes --no-wait
echo "Deletion initiated asynchronously. Verify in Azure Portal that '${RG}' is removed."
