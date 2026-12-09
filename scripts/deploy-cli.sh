#!/usr/bin/env bash
# Fast Azure CLI deployment for Azure Sentinel & Linux Security Monitoring Lab
# Run in Azure Cloud Shell (https://shell.azure.com)
set -euo pipefail

RG="rg-sentinel-linux-lab"
LOCATION="${LOCATION:-centralindia}"
VNET="vnet-sec-lab"
SUBNET="snet-workloads"
NSG="nsg-linux-sec-01"
VM_NAME="vm-linux-sec-01"
ADMIN_USER="secadmin"
SUFFIX=$(openssl rand -hex 3)
LAW_NAME="law-sentinel-${SUFFIX}"
KV_NAME="kv-seclab-${SUFFIX}"
ADMIN_IP="$(curl -s https://ifconfig.me)/32"

echo "[1/7] Creating Resource Group: ${RG} (${LOCATION})..."
az group create --name "$RG" --location "$LOCATION" --output none

echo "[2/7] Creating VNet, Subnet, and least-privilege NSG (SSH restricted to ${ADMIN_IP})..."
az network nsg create -g "$RG" -n "$NSG" --output none
az network nsg rule create -g "$RG" --nsg-name "$NSG" -n Allow-SSH-Admin-Only \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$ADMIN_IP" --destination-port-ranges 22 --output none
az network vnet create -g "$RG" -n "$VNET" --address-prefix 10.10.0.0/16 \
  --subnet-name "$SUBNET" --subnet-prefix 10.10.1.0/24 --network-security-group "$NSG" --output none

echo "[3/7] Creating Log Analytics Workspace & onboarding Microsoft Sentinel..."
az monitor log-analytics workspace create -g "$RG" -n "$LAW_NAME" -l "$LOCATION" --retention-time 30 --output none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW_NAME" --query id -o tsv)
az sentinel onboarding-state create -g "$RG" -w "$LAW_NAME" --name default --output none || \
  echo "Note: Enable Microsoft Sentinel in Azure Portal if sentinel CLI extension is not installed."

echo "[4/7] Creating Azure Key Vault with RBAC authorization..."
az keyvault create -g "$RG" -n "$KV_NAME" -l "$LOCATION" --enable-rbac-authorization true --output none

echo "[5/7] Provisioning Ubuntu 22.04 LTS VM (${VM_NAME}) with Managed Identity..."
az vm create -g "$RG" -n "$VM_NAME" \
  --image Ubuntu2204 \
  --size Standard_B1s \
  --vnet-name "$VNET" --subnet "$SUBNET" --nsg "$NSG" \
  --admin-username "$ADMIN_USER" \
  --generate-ssh-keys \
  --assign-identity \
  --output none

echo "[6/7] Installing Azure Monitor Agent (AMA) on Linux VM..."
az vm extension set \
  --name AzureMonitorLinuxAgent \
  --publisher Microsoft.Azure.Monitor \
  --resource-group "$RG" \
  --vm-name "$VM_NAME" \
  --enable-auto-upgrade true --output none

VM_IP=$(az vm show -d -g "$RG" -n "$VM_NAME" --query publicIps -o tsv)
echo "[7/7] Deployment Complete!"
echo "  Resource Group : ${RG}"
echo "  Linux VM IP    : ${VM_IP}"
echo "  Log Analytics  : ${LAW_NAME} (${LAW_ID})"
echo "  Key Vault      : ${KV_NAME}"
echo ""
echo "Next: SSH into the VM -> ssh ${ADMIN_USER}@${VM_IP}"
echo "      Run teardown when finished -> ./scripts/teardown.sh"
