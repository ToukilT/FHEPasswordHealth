import { DeployFunction } from "hardhat-deploy/types";
import { HardhatRuntimeEnvironment } from "hardhat/types";

const func: DeployFunction = async (hre: HardhatRuntimeEnvironment) => {
  const { deployments, getNamedAccounts } = hre;
  const { deploy, log } = deployments;
  const { deployer } = await getNamedAccounts();

  const res = await deploy("FHEPasswordHealth", {
    from: deployer,
    args: [],
    log: true,
  });

  log(`✅ FHEPasswordHealth deployed at: ${res.address}`);
};

export default func;
func.id = "deploy_FHEPasswordHealth";
func.tags = ["FHEPasswordHealth"];
