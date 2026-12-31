//! Pairing (SPEC.md § 5.2): the device asks scopes, shows a code, polls.

use super::{
    Call, Client, DeviceKey, Error, Pairing, PairingCode, PairingToken, Result, SCHEMA, Transport,
    Value, check_pairing_code, document, json, set,
};
use super::{Reply, load_json};
use crate::asks::{PairingStage, Why, read_asks_of, services_plan};
use crate::generated::models::ClientApp;
use crate::telemetry::USES;

impl<T: Transport> Client<T> {
    /// Starts a pairing: the device asks `scopes`, with a key that binds the
    /// token to it when `key` is given, and says which `app` it runs (§ 5.2),
    /// which whoever approves is shown. Show the code, then poll.
    ///
    /// Give the `key` this device made for this server before, when it kept one
    /// (SPEC.md § 5.4), even after [`sign_out`](Self::sign_out); only for the
    /// same `uid`, reached at the same origin or with the key pinned there
    /// (L-5.4-17). A new one is made for any other server, and once the app's
    /// data was erased (L-5.4-18).
    ///
    /// # Errors
    ///
    /// When the request is not one the specification allows, or the server's
    /// code fails the checks of § 5.2, or any error of the exchange;
    /// [`Error::NotAgreed`], and nothing sent, to a server that requires
    /// something (SPEC.md § 5.10): ask first, then [`pair_agreed`](Self::pair_agreed).
    /// Likewise for a required service whose scope is asked for (§ 5.12):
    /// [`pair_agreed_services`](Self::pair_agreed_services).
    pub fn pair(
        &mut self,
        device: &str,
        scopes: &[&str],
        key: Option<DeviceKey>,
        invitation: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<Pairing> {
        self.pair_with(device, scopes, key, invitation, app, None, &[])
    }

    /// [`pair`](Self::pair) with a server that requires something (the
    /// handshake's `asks`, SPEC.md § 5.10): `agreed` is the required choices
    /// that its user accepted on the screen shown first, the `agreed` of
    /// [`pairing_plan`](crate::asks::pairing_plan). It is sent only to such a
    /// server (L-5.10-72).
    ///
    /// # Errors
    ///
    /// Those of [`pair`](Self::pair); [`Error::NotAgreed`], and nothing sent,
    /// when a required use is not in `agreed` (L-5.10-70), or when the server
    /// requires a choice that this version does not know (L-5.10-71).
    pub fn pair_agreed<A: AsRef<str>>(
        &mut self,
        device: &str,
        scopes: &[&str],
        key: Option<DeviceKey>,
        invitation: Option<&str>,
        app: Option<&ClientApp>,
        agreed: &[A],
    ) -> Result<Pairing> {
        let agreed: Vec<&str> = agreed.iter().map(AsRef::as_ref).collect();
        self.pair_with(device, scopes, key, invitation, app, Some(&agreed), &[])
    }

    /// [`pair_agreed`](Self::pair_agreed) with a server that requires a service
    /// (SPEC.md § 5.12): `agreed_services` is those its user accepted, the
    /// `agreed_services` of [`services_plan`]. Only
    /// the required ones among the asked `scopes` are sent, and only to a server
    /// that requires one (L-5.12-8). `agreed` is empty where nothing of
    /// telemetry is required. An invitation is redeemed the same way.
    ///
    /// # Errors
    ///
    /// Those of [`pair_agreed`](Self::pair_agreed); [`Error::NotAgreed`], and
    /// nothing sent, when a required service whose scope is asked for is not in
    /// `agreed_services` (L-5.12-13), or when the server requires a service that
    /// this version does not know (L-5.12-7).
    #[allow(clippy::too_many_arguments)]
    pub fn pair_agreed_services<A: AsRef<str>, S: AsRef<str>>(
        &mut self,
        device: &str,
        scopes: &[&str],
        key: Option<DeviceKey>,
        invitation: Option<&str>,
        app: Option<&ClientApp>,
        agreed: &[A],
        agreed_services: &[S],
    ) -> Result<Pairing> {
        let agreed: Vec<&str> = agreed.iter().map(AsRef::as_ref).collect();
        let services: Vec<&str> = agreed_services.iter().map(AsRef::as_ref).collect();
        self.pair_with(
            device,
            scopes,
            key,
            invitation,
            app,
            Some(&agreed),
            &services,
        )
    }

    /// What a pairing request says in `agreed_services`, by the handshake's
    /// `asks`: nothing to a server that requires no service of those asked for,
    /// the required ones its user agreed to otherwise.
    fn agreed_services_for(
        &self,
        scopes: &[&str],
        accepted: &[&str],
    ) -> Result<Option<Vec<String>>> {
        let asks = self.hello.as_ref().and_then(|h| h.asks.as_ref());
        let plan = services_plan(asks.map(|a| json!(a)).as_ref(), scopes, Some(accepted));
        match plan.why {
            Some(why) => Err(Error::NotAgreed { why }),
            None => Ok(plan.agreed_services),
        }
    }

    /// What a pairing request says in `agreed`, by the handshake's `asks`:
    /// nothing to a server that requires nothing, the required choices its user
    /// agreed to otherwise. A section may lack, which the app may not read.
    fn agreed_for(&self, agreed: Option<&[&str]>) -> Result<Option<Vec<String>>> {
        let said = read_asks_of(self.hello.as_ref().and_then(|h| h.asks.as_ref()));
        if said.older {
            return Err(Error::NotAgreed { why: Why::Older });
        }
        if said.required.is_empty() {
            return Ok(None);
        }
        let accepted = agreed.ok_or(Error::NotAgreed { why: Why::Refused })?;
        let has = |c: &String| accepted.contains(&c.as_str());
        if said
            .required
            .iter()
            .any(|c| USES.contains(&c.as_str()) && !has(c))
        {
            return Err(Error::NotAgreed { why: Why::Refused });
        }
        Ok(Some(said.required.into_iter().filter(has).collect()))
    }

    #[allow(clippy::too_many_arguments)]
    fn pair_with(
        &mut self,
        device: &str,
        scopes: &[&str],
        key: Option<DeviceKey>,
        invitation: Option<&str>,
        app: Option<&ClientApp>,
        agreed: Option<&[&str]>,
        agreed_services: &[&str],
    ) -> Result<Pairing> {
        self.known()?;
        if device.trim().is_empty() || device.len() > 512 {
            return Err(Error::field(
                "device is the device's name, 512 bytes at most",
                "device",
            ));
        }
        if scopes.is_empty() {
            return Err(Error::field("ask for one scope at least", "scopes"));
        }
        let mut unique: Vec<&str> = Vec::new();
        for s in scopes {
            if !unique.contains(s) {
                unique.push(s);
            }
        }
        let mut body = json!({ "schema": SCHEMA, "device": device, "scopes": unique });
        if let Some(k) = &key {
            set(&mut body, "key", k.document());
        }
        if let Some(i) = invitation {
            set(&mut body, "invitation", Value::String(i.to_owned()));
        }
        if let Some(app) = app {
            super::account::check_app(app)?;
            set(&mut body, "app", json!(app));
        }
        if let Some(agreed) = self.agreed_for(agreed)? {
            set(&mut body, "agreed", json!(agreed));
        }
        if let Some(services) = self.agreed_services_for(&unique, agreed_services)? {
            set(&mut body, "agreed_services", json!(services));
        }
        let mut call = Call::get("pairing", "/pairing");
        call.method = "POST";
        call.anonymous = true;
        call.body = Some(serde_json::to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        call.statuses = &[200, 201];
        let reply = self.send(&call)?;
        let code: PairingCode = document(&reply.body, "pairing")?;
        check_pairing_code(&code, &self.root)?;
        let spki = self.last_spki.clone();
        if let Some(s) = &spki {
            self.transport.pin_seen(s);
        }
        let poll_url = self.on_origin_url(&code.poll, "pairing poll")?;
        Ok(Pairing {
            document: code,
            key,
            spki,
            poll_url,
            started: (self.options.clock)(),
            state: PairingStage::Waiting,
            said: None,
        })
    }

    /// One poll: the token once approved (the client then uses it), `None`
    /// while waiting; `Gone` when refused, expired or collected.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn poll_pairing(&mut self, pairing: &Pairing) -> Result<Option<PairingToken>> {
        let reply = self.poll_reply(pairing)?;
        self.collect(pairing, &reply)
    }

    /// [`poll_pairing`](Self::poll_pairing), which also keeps in `pairing`
    /// where it stands and the seconds left (L-5.2-19 to L-5.2-21):
    /// [`Pairing::progress`] is then what to show. At a 410, `pairing.state`
    /// says which end it was: `Refused` or `Expired` when the server told,
    /// `Ended` otherwise.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn follow_pairing(&mut self, pairing: &mut Pairing) -> Result<Option<PairingToken>> {
        let answer = self.poll_reply(pairing);
        let now = (self.options.clock)();
        match answer {
            Ok(reply) if reply.status == 202 => {
                // Read without trust: what is not a small JSON object is none.
                let doc = load_json(&reply.body, reply.body.len().max(1), "pairing state").ok();
                pairing.read(202, doc.as_ref(), now);
                Ok(None)
            }
            Ok(reply) => {
                let token = self.collect(pairing, &reply)?;
                pairing.read(200, None, now);
                Ok(token)
            }
            Err(Error::Problem(problem)) if problem.status == 410 => {
                let how = problem.problem.as_ref().and_then(|p| p.pairing.as_deref());
                pairing.read(410, Some(&json!({ "pairing": how })), now);
                Err(Error::Problem(problem))
            }
            Err(error) => Err(error),
        }
    }

    fn poll_reply(&mut self, pairing: &Pairing) -> Result<Reply> {
        let mut call = Call::get("pairing poll", "");
        call.url = Some(self.on_origin_url(&pairing.poll_url, "pairing poll")?);
        call.anonymous = true;
        call.signer = pairing.key.as_ref();
        call.statuses = &[200];
        call.empty_statuses = &[202];
        call.empty_body = true;
        self.send(&call)
    }

    fn collect(&mut self, pairing: &Pairing, reply: &Reply) -> Result<Option<PairingToken>> {
        if reply.status == 202 {
            return Ok(None);
        }
        let token: PairingToken = document(&reply.body, "pairing poll")?;
        let key = if token.bound == Some(false) {
            None
        } else {
            pairing.key.clone()
        };
        self.set_token(Some(&token.token), key)?;
        Ok(Some(token))
    }
}
