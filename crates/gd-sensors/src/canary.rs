//! Bitcoin Core's online login check. Only a successful check releases the
//! two read replies to the scanner. It proves the three canaries were denied,
//! without assuming anything about other methods in the node's whitelist.

use crate::creds::SensorCredentials;
use crate::http::{Auth, Client, Request, Response};
use crate::identify::{Gated, rpc_method};
use gd_core::privilege::bitcoind::{self, BitcoindRefusal, CanaryReply, CanaryRpc};

struct RpcCanary<'a> {
    client: &'a mut Client,
    creds: &'a SensorCredentials,
    gated: &'a Gated<'a>,
    network: Option<Response>,
    blockchain: Option<Response>,
}

impl CanaryRpc for RpcCanary<'_> {
    fn call(&mut self, method: &str) -> CanaryReply {
        let Some(method) = rpc_method(method) else {
            return CanaryReply::NoReply;
        };
        let Some(Auth::Basic(basic)) = self.creds.auth_for(self.gated, ("rpc", method)) else {
            return CanaryReply::NoReply;
        };
        let Ok(request) = Request::json_rpc(method) else {
            return CanaryReply::NoReply;
        };
        let auth = Auth::Basic(basic.for_gated_core(self.gated));
        let Ok(response) = self.client.call(&self.gated.target(), &request.auth(auth)) else {
            return CanaryReply::NoReply;
        };
        let status = response.status;
        match (method, status) {
            ("getnetworkinfo", 200) => self.network = Some(response),
            ("getblockchaininfo", 200) => self.blockchain = Some(response),
            _ => {}
        }
        CanaryReply::Status(status)
    }
}

/// Returns the two replies in privilege-check order only after all five calls pass.
pub(crate) fn check(
    user: &str,
    client: &mut Client,
    creds: &SensorCredentials,
    gated: &Gated<'_>,
) -> Result<(Response, Response), BitcoindRefusal> {
    let mut rpc = RpcCanary {
        client,
        creds,
        gated,
        network: None,
        blockchain: None,
    };
    bitcoind::check(user, &mut rpc)?;
    rpc.network
        .zip(rpc.blockchain)
        .ok_or(BitcoindRefusal::CouldNotProve)
}
