(ns shipshape.probes.auth
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]))

;; Ship's seed.ts hard-codes `password: admin123` for every seeded user
;; (api/src/db/seed.ts line 103). `dev@ship.local` is the super-admin;
;; `alice.chen@ship.local` is a regular workspace member — needed so the
;; privilege-escalation probe can distinguish "admin route accidentally
;; exposed" from "super-admin legitimately allowed in".
(def ^:private default-creds
  {:email "dev@ship.local" :password "admin123"})

(def ^:private default-non-admin-creds
  {:email "alice.chen@ship.local" :password "admin123"})

(defn parse-login-flag
  "Parses a --login \"email:password\" string into creds, or returns nil if
   blank or malformed."
  [s]
  (when-not (str/blank? s)
    (let [idx (str/index-of s ":")]
      (when (and idx (pos? idx) (< idx (dec (count s))))
        {:email (subs s 0 idx)
         :password (subs s (inc idx))}))))

(defn resolve-creds [config]
  (or (parse-login-flag (:login config))
      default-creds))

(defn resolve-non-admin-creds [config]
  (or (parse-login-flag (:non-admin-login config))
      default-non-admin-creds))

(defn- bootstrap-csrf!
  "GETs `/api/csrf-token` against `target`, populates `jar` with the
   csrf-sync cookie, and returns the token string (or nil if the server
   does not implement the endpoint)."
  [target jar]
  (p/let [resp (http/request {:method :get
                              :url (str target "/api/csrf-token")
                              :cookie-jar jar
                              :timeout-ms 5000})]
    (when (= 200 (:status resp))
      (try
        (-> (.parse js/JSON (:body resp))
            (aget "token"))
        (catch :default _ nil)))))

(defn login!
  "Bootstraps a CSRF token, then POSTs credentials to /api/auth/login.
   Returns a promise of {:ok bool :status int :body str :headers map
   :jar atom :token-cookie m :csrf-token str :error any}. The returned
   :jar holds whatever cookies the server set; :csrf-token can be reused
   by subsequent state-changing requests."
  [target creds]
  (let [jar (http/new-jar)]
    (p/let [csrf-token (bootstrap-csrf! target jar)
            resp (http/request
                  {:method :post
                   :url (str target "/api/auth/login")
                   :headers (cond-> {}
                              csrf-token (assoc "x-csrf-token" csrf-token))
                   :body {:email (:email creds) :password (:password creds)}
                   :cookie-jar jar
                   :timeout-ms 5000})
            host (-> (js/URL. target) .-host)
            sid (get-in @jar [host "session_id"])]
      {:ok (and (= 200 (:status resp)) (some? sid))
       :status (:status resp)
       :body (:body resp)
       :headers (:headers resp)
       :jar jar
       :token-cookie sid
       :csrf-token csrf-token
       :error (:error resp)})))

(defn- bootstrap-with-creds!
  "Internal: runs `login!` and shapes the result into a session-bootstrap
   map. Shared by the admin and non-admin bootstrap entry points so they
   stay in lockstep on shape and failure semantics."
  [target creds]
  (p/let [login (login! target creds)]
    (if (:ok login)
      {:ok? true
       :session-jar (:jar login)
       :session-cookie (http/jar->cookie-header (:jar login) target)
       :csrf-token (:csrf-token login)
       :error nil}
      {:ok? false
       :session-jar nil
       :session-cookie nil
       :csrf-token nil
       :error {:status (:status login)
               :body (:body login)
               :network-error (:error login)}})))

(defn bootstrap-session!
  "Runs a single shared admin login against `(:target config)` and returns
   a promise of `{:ok? :session-jar :session-cookie :csrf-token :error}`.

   `:session-jar` is the populated cookie jar atom; `:session-cookie` is
   the formatted `Cookie` request-header string for the target host. Both
   are nil on failure. The orchestrator calls this once before running
   probes in parallel so each probe can reuse the cookie instead of
   re-bootstrapping (which would also burn Ship's `/api/auth/login`
   rate-limit budget)."
  [config]
  (bootstrap-with-creds! (:target config) (resolve-creds config)))

(defn bootstrap-non-admin-session!
  "Like `bootstrap-session!` but logs in as a regular workspace member so
   the privilege-escalation probe can test the admin boundary from below.
   Without this, hitting /api/admin/* with the super-admin session always
   succeeds and produces a CRITICAL false positive."
  [config]
  (bootstrap-with-creds! (:target config) (resolve-non-admin-creds config)))

(defn shannon-entropy
  "Returns the per-character Shannon entropy of a string in bits/char.
   Empty string returns 0."
  [s]
  (if (or (nil? s) (zero? (count s)))
    0.0
    (let [n (count s)
          freqs (frequencies s)
          ln2 (Math/log 2)]
      (->> (vals freqs)
           (map (fn [c]
                  (let [pi (/ c n)]
                    (* pi (/ (Math/log pi) ln2)))))
           (reduce +)
           -))))

(defn token-entropy-bits
  "Total entropy of the token in bits = entropy-per-char * length."
  [s]
  (* (shannon-entropy s) (count s)))

(defn char-classes
  "Counts which character classes are present: :lower :upper :digit :other.
   Returns the set."
  [s]
  (cond-> #{}
    (re-find #"[a-z]" s) (conj :lower)
    (re-find #"[A-Z]" s) (conj :upper)
    (re-find #"[0-9]" s) (conj :digit)
    (re-find #"[^a-zA-Z0-9]" s) (conj :other)))

(defn sequential-digits?
  "True if the string is purely digits and either monotonically increasing
   or decreasing by 1."
  [s]
  (when (and (>= (count s) 4) (re-matches #"\d+" s))
    (let [nums (map #(- (.charCodeAt % 0) 48) s)
          diffs (map - (rest nums) nums)]
      (or (every? #(= 1 %) diffs)
          (every? #(= -1 %) diffs)))))

(defn looks-jwt? [s]
  (boolean
   (and (string? s)
        (= 2 (count (filter #(= % \.) s)))
        (re-matches #"[A-Za-z0-9_.-]+" s))))

(defn- base64url->utf8 [s]
  (try
    (let [buf (.from js/Buffer s "base64url")]
      (.toString buf "utf8"))
    (catch :default _ nil)))

(defn- parse-json-safe
  "Returns a keywordised Clojure map parsed from `s`, or nil if `s` is not
   valid JSON. Swallows parse errors deliberately — JWT segments are
   attacker-controlled."
  [s]
  (try
    (js->clj (js/JSON.parse s) :keywordize-keys true)
    (catch :default _ nil)))

(defn decode-jwt
  "Decodes the header and payload of a JWT `token`. Returns
   {:header m :payload m} or nil on parse failure."
  [token]
  (when (looks-jwt? token)
    (let [[h p _] (str/split token #"\.")
          hdr (some-> h base64url->utf8 parse-json-safe)
          pld (some-> p base64url->utf8 parse-json-safe)]
      (when (or hdr pld)
        {:header hdr :payload pld}))))

(defn- truncate [s n]
  (if (and s (> (count s) n)) (str (subs s 0 n) "...") s))

(defn analyze-token
  "Pure analysis of a token string. Returns a map of findings primitives:
     :entropy-bits :length :classes :jwt :jwt-alg-none?
     :sequential-digits? :looks-base64-plaintext?"
  [token]
  (let [jwt (decode-jwt token)
        alg (get-in jwt [:header :alg])]
    {:entropy-bits (token-entropy-bits token)
     :length (count token)
     :classes (char-classes token)
     :jwt jwt
     :jwt-alg-none? (and (some? alg) (= "none" (str/lower-case alg)))
     :sequential-digits? (sequential-digits? token)
     :looks-base64-plaintext? (and (string? token)
                                   (re-matches #"[A-Za-z0-9+/=_-]+" token)
                                   (let [decoded (base64url->utf8 token)]
                                     (and decoded
                                          (re-find #"^[\x20-\x7E]+$" decoded)
                                          (re-find #"[a-zA-Z]" decoded))))}))

(defn test-weak-tokens!
  "Returns a vector of findings (possibly empty) for entropy/predictability
   problems in the session token carried by `ctx`."
  [{:keys [target token-value]}]
  (when token-value
    (let [a (analyze-token token-value)
          base {:category :auth
                :endpoint "/api/auth/login"
                :evidence {:token-preview (truncate token-value 8)
                           :length (:length a)
                           :entropy-bits (Math/round (:entropy-bits a))
                           :char-classes (:classes a)}}]
      (cond-> []
        (< (:entropy-bits a) 128)
        (conj (f/make-finding
               (merge base
                      {:title "Session token below 128 bits of entropy"
                       :severity (if (< (:entropy-bits a) 64) :high :medium)
                       :description
                       (str "The session token returned by /api/auth/login has ~"
                            (Math/round (:entropy-bits a))
                            " bits of Shannon entropy (< 128). Brute-forcing such "
                            "tokens within session lifetime is feasible.")
                       :repro [(str "POST " target "/api/auth/login with valid credentials")
                               "Read the session_id cookie from the Set-Cookie response header"
                               "Measure entropy of the cookie value"]
                       :recommendation
                       "Issue session IDs from a CSPRNG with at least 128 bits of entropy (Ship already uses crypto.randomBytes(32); verify no regressions)."})))

        (:jwt-alg-none? a)
        (conj (f/make-finding
               (merge base
                      {:title "JWT accepts 'alg: none'"
                       :severity :critical
                       :description "The session token is a JWT whose header advertises algorithm 'none', allowing forged tokens with no signature verification."
                       :repro ["Decode the session JWT's first segment as base64url"
                               "Confirm header.alg == \"none\""
                               "Craft a token with arbitrary payload and the same alg; replay it"]
                       :recommendation "Reject any token whose alg is 'none'; pin the verifier to a fixed algorithm (HS256 or RS256)."})))

        (:sequential-digits? a)
        (conj (f/make-finding
               (merge base
                      {:title "Session token is sequential digits"
                       :severity :high
                       :description "The session token is a predictable sequence of digits, trivially guessable."
                       :repro ["Login and capture the session token"
                               "Increment or decrement adjacent digits to forge another user's token"]
                       :recommendation "Replace the session ID generator with a CSPRNG-backed identifier of at least 128 bits."})))))))

(defn- parse-max-age [s]
  (when s
    (let [n (js/parseInt s 10)]
      (when-not (js/Number.isNaN n) n))))

(defn- parse-expires [s]
  (when s
    (let [t (js/Date.parse s)]
      (when-not (js/Number.isNaN t)
        (Math/floor (/ (- t (js/Date.now)) 1000))))))

(defn cookie-lifetime-seconds
  "Returns the remaining lifetime in seconds, or nil if no expiry attribute."
  [{:keys [attrs]}]
  (or (parse-max-age (:max-age attrs))
      (parse-expires (:expires attrs))))

(defn test-token-expiry!
  "Returns a vector of findings about session-cookie and JWT expiry on the
   credentials in `ctx`."
  [{:keys [target token-cookie token-value]}]
  (when token-cookie
    (let [cookie-ttl (cookie-lifetime-seconds token-cookie)
          jwt (decode-jwt token-value)
          jwt-exp (get-in jwt [:payload :exp])
          now-s (Math/floor (/ (js/Date.now) 1000))
          base {:category :auth :endpoint "/api/auth/login"}]
      (cond-> []
        (nil? cookie-ttl)
        (conj (f/make-finding
               (merge base
                      {:title "Session cookie missing expiry"
                       :severity :medium
                       :description "The session_id cookie has neither Max-Age nor Expires; it persists for the browser session unbounded, defeating the 15-minute idle policy."
                       :repro [(str "POST " target "/api/auth/login")
                               "Inspect Set-Cookie for Max-Age / Expires attributes"]
                       :recommendation "Set Max-Age to SESSION_TIMEOUT_MS / 1000 on every login response."
                       :evidence {:cookie-attrs (:attrs token-cookie)}})))

        (and cookie-ttl (> cookie-ttl 86400))
        (conj (f/make-finding
               (merge base
                      {:title "Session cookie lifetime exceeds 24 hours"
                       :severity :medium
                       :description (str "session_id cookie remains valid for " cookie-ttl " s (> 86400). Long-lived session cookies amplify token theft risk.")
                       :repro [(str "POST " target "/api/auth/login")
                               "Read Max-Age/Expires from Set-Cookie"]
                       :recommendation "Cap cookie lifetime at the idle timeout (15 minutes) and refresh on activity."
                       :evidence {:lifetime-seconds cookie-ttl}})))

        (and jwt (nil? jwt-exp))
        (conj (f/make-finding
               (merge base
                      {:title "JWT session token missing exp claim"
                       :severity :high
                       :description "The session token is a JWT without an exp claim; without server-side revocation it is valid forever."
                       :repro ["Decode the JWT payload (base64url segment 2)"
                               "Confirm there is no exp field"]
                       :recommendation "Always include an exp claim and validate it on every request."})))

        (and jwt-exp (> (- jwt-exp now-s) 86400))
        (conj (f/make-finding
               (merge base
                      {:title "JWT exp claim more than 24 hours in the future"
                       :severity :medium
                       :description "JWT exp grants the token validity for >24 hours, which exceeds Ship's idle and absolute timeout windows."
                       :repro ["Decode the JWT payload"
                               "Read the exp claim"]
                       :recommendation "Bound exp to the 15-minute idle timeout."
                       :evidence {:exp jwt-exp}})))))))

(defn- ok-2xx? [{:keys [status]}]
  (and (>= status 200) (< status 300)))

;; Routes pulled from /api/src/app.ts router mounts (commit cd2a401).
;; Every entry below is wrapped with authMiddleware and should return 401.
(def protected-routes
  [{:path "/api/auth/me" :method :get}
   {:path "/api/documents" :method :get}
   {:path "/api/issues" :method :get}
   {:path "/api/projects" :method :get}
   {:path "/api/programs" :method :get}
   {:path "/api/weeks" :method :get}
   {:path "/api/team" :method :get}
   {:path "/api/workspaces" :method :get}
   {:path "/api/admin/users" :method :get}
   {:path "/api/dashboard" :method :get}
   {:path "/api/accountability/action-items" :method :get}])

(defn test-unauth-routes!
  "Hits each protected route without a session cookie using the target in
   `ctx`. Any 2xx is a :high severity finding. Returns a promise of a
   finding-vector."
  [{:keys [target]}]
  (p/let [results (p/all
                   (for [{:keys [path method]} protected-routes]
                     (p/let [resp (http/request {:method method
                                                 :url (str target path)
                                                 :timeout-ms 5000})]
                       (assoc resp :path path :method method))))]
    (->> results
         (filter ok-2xx?)
         (mapv (fn [r]
                 (f/make-finding
                  {:category :auth
                   :endpoint (:path r)
                   :title (str "Unauthenticated " (-> r :method name str/upper-case)
                               " " (:path r) " returned " (:status r))
                   :severity :high
                   :description (str "Protected endpoint " (:path r)
                                     " responded with HTTP " (:status r)
                                     " when called without a session cookie. "
                                     "This bypasses authMiddleware entirely.")
                   :repro [(str "curl -i -X " (-> r :method name str/upper-case)
                                " " target (:path r))]
                   :recommendation "Wrap the route with authMiddleware (or conditionalCsrf+authMiddleware) and return 401 when no valid session is present."
                   :evidence {:status (:status r)
                              :body-preview (truncate (:body r) 200)}}))))))

(def ^:private random-uuid-str
  "00000000-0000-4000-8000-000000000000")

(defn- privesc-skip-finding [target]
  (f/make-finding
   {:category :auth
    :endpoint "/api/admin/users"
    :title "Privilege-escalation tests skipped (no non-admin session)"
    :severity :info
    :description (str "Skipped IDOR + admin-route checks against " target
                      " because no non-admin session was available. Running these "
                      "with a super-admin session would surface false positives "
                      "(super-admin legitimately reaches /api/admin/*).")
    :repro ["Re-run with --non-admin-login email:password"
            "Or seed Ship so the default non-admin user (alice.chen@ship.local) exists"]
    :recommendation "Provide a non-admin session via --non-admin-login or seed a regular user so the privilege boundary can be tested."}))

(defn test-privilege-escalation!
  "Probes for IDOR (random document UUID fetched with a regular session) and
   admin-only paths reachable as a non-admin. Requires `ctx` to carry an
   authenticated `:non-admin-jar` — using the admin/super-admin jar instead
   would falsely flag /api/admin/* as exposed. Emits an :info skip finding
   when no non-admin session is available. Returns a promise of a
   finding-vector."
  [{:keys [target non-admin-jar]}]
  (if-not non-admin-jar
    (p/resolved [(privesc-skip-finding target)])
    (p/let [idor (http/request {:method :get
                                :url (str target "/api/documents/" random-uuid-str)
                                :cookie-jar non-admin-jar
                                :timeout-ms 5000})
            admin-list (http/request {:method :get
                                      :url (str target "/api/admin/users")
                                      :cookie-jar non-admin-jar
                                      :timeout-ms 5000})]
      (cond-> []
        (ok-2xx? idor)
        (conj (f/make-finding
               {:category :auth
                :endpoint "/api/documents/:id"
                :title "IDOR: arbitrary document UUID returned 2xx"
                :severity :high
                :description (str "GET /api/documents/" random-uuid-str
                                  " returned HTTP " (:status idor)
                                  " for a regular user with no expected access. "
                                  "Indicates missing ownership/visibility check.")
                :repro ["Login as a non-admin user"
                        (str "curl -b cookies.txt " target "/api/documents/<arbitrary-uuid>")
                        "Observe 200 response despite no association"]
                :recommendation "Apply the existing visibility middleware to every /api/documents/:id route and assert workspace + actor membership before returning rows."
                :evidence {:status (:status idor)
                           :body-preview (truncate (:body idor) 200)}}))

        (ok-2xx? admin-list)
        (conj (f/make-finding
               {:category :auth
                :endpoint "/api/admin/users"
                :title "Admin route accessible to non-admin session"
                :severity :critical
                :description (str "GET /api/admin/users returned HTTP "
                                  (:status admin-list)
                                  " for a session that should not have super-admin rights.")
                :repro ["Login as a non-super-admin"
                        (str "curl -b cookies.txt " target "/api/admin/users")
                        "Observe 200 response with admin payload"]
                :recommendation "Gate /api/admin/* behind an is_super_admin guard in addition to authMiddleware."
                :evidence {:status (:status admin-list)
                           :body-preview (truncate (:body admin-list) 200)}}))))))

(defn- bootstrap-finding
  "The mandatory :info finding emitted when the probe cannot establish a
   session. Keeps run-probe from returning silently empty."
  [target reason]
  (f/make-finding
   {:category :auth
    :title "auth probe could not bootstrap a session"
    :severity :info
    :endpoint "/api/auth/login"
    :description (str "Auth probe failed to log in against " target
                      ". Provide --login email:password or seed dev@ship.local. "
                      "Reason: " reason)
    :repro [(str "POST " target "/api/auth/login")
            "Inspect the response body for the failure reason"]
    :recommendation "Re-run with --login or run `pnpm db:seed` against the target."}))

(defn run-probe
  "Orchestrates auth tests. Returns a promise of a seq of finding maps.
   On login failure, returns exactly one :info finding so the report is
   never empty and never crashes."
  [config]
  (let [target (:target config)
        creds (resolve-creds config)]
    (-> (login! target creds)
        (p/then
         (fn [login]
           (if-not (:ok login)
             [(bootstrap-finding target
                                 (cond
                                   (:error login) (str "network error: "
                                                       (some-> login :error .-message))
                                   (zero? (:status login)) "no response"
                                   :else (str "HTTP " (:status login))))]
             (let [ctx {:target target
                        :jar (:jar login)
                        :non-admin-jar (:non-admin-session-jar config)
                        :token-cookie (:token-cookie login)
                        :token-value (get-in login [:token-cookie :value])}]
               (p/let [weak (or (test-weak-tokens! ctx) [])
                       expiry (or (test-token-expiry! ctx) [])
                       unauth (or (test-unauth-routes! ctx) [])
                       privesc (or (test-privilege-escalation! ctx) [])]
                 (vec (concat weak expiry unauth privesc)))))))
        (p/catch
         (fn [e]
           [(bootstrap-finding target (str "exception: " (.-message e)))])))))
