(ns shipshape.probes.websocket
  (:require ["ws" :as ws]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]))

(def ^:private default-doc-type "wiki")
;; UUID intentionally outside Ship's seed range — used ONLY by the
;; non-existent-doc probe to verify the collab upgrade rejects unknown
;; rooms. All other WS sub-tests target the seeded id resolved by
;; `bootstrap-doc!`.
(def ^:private nonexistent-doc-id "00000000-0000-4000-8000-000000000000")
(def ^:private open-state 1)
(def ^:private connect-timeout-ms 3000)
(def ^:private settle-ms 300)
(def ^:private healthcheck-timeout-ms 2000)
(def ^:private size-progression [1024 102400 1048576 10485760])
(def ^:private mb-threshold 1048576)
(def ^:private preflight-timeout-ms 4000)
;; Ship's collaboration server limits 30 conn/min/IP (api/src/collaboration/index.ts).
;; 35 in a burst gives a small but non-zero rejection budget if the limiter is on.
(def ^:private conn-burst-count 35)
;; Ship's per-conn cap is 50 msg/sec. 75 in <1.5s should trip it if active.
(def ^:private msg-burst-count 75)
(def ^:private burst-window-ms 1500)

(defn- ws-base [config]
  (or (:ws config) "ws://localhost:3000"))

(defn- http-base [config]
  (or (:target config) "http://localhost:3000"))

(defn- resolved-doc-id [config]
  (:ws-doc-id config))

(defn- resolved-doc-type [config]
  (or (:ws-doc-type config) default-doc-type))

(defn- collab-url
  "URL of the live /collaboration/<type>:<id> channel for `config`. When
   `doc-id` is supplied, uses it verbatim (the non-existent-doc probe
   relies on this). Otherwise reads the bootstrapped id off `config`."
  ([config]
   (str (ws-base config) "/collaboration/"
        (resolved-doc-type config) ":" (resolved-doc-id config)))
  ([config doc-type doc-id]
   (str (ws-base config) "/collaboration/" doc-type ":" doc-id)))

(defn- session-cookie
  "Returns the auth cookie string for upgrade requests, or nil if none configured.
   :session-cookie wins; :login-cookie is the auth probe's name for the same value."
  [config]
  (or (:session-cookie config) (:login-cookie config)))

(defn- ws-headers [config]
  (when-let [c (session-cookie config)]
    #js {:Cookie c}))

(defn- timer [ms]
  (p/create
   (fn [resolve _reject]
     (js/setTimeout #(resolve :timeout) ms))))

(defn- close-quietly [sock]
  (try
    (when (and sock (not= (.-readyState sock) 3))
      (.close sock))
    (catch :default _ nil)))

(defn- attempt-connect
  "Opens a connection and records whether open/close/error/upgrade-status happened
   before connect-timeout-ms. Resolves to {:opened :closed :close-code :close-reason
   :error :http-status :ws}."
  [url config]
  (p/create
   (fn [resolve _reject]
     (let [state (atom {:opened false :closed false :close-code nil
                        :close-reason nil :error nil :http-status nil})
           done? (atom false)
           done! (fn [extras]
                   (when-not @done?
                     (reset! done? true)
                     (swap! state merge extras)
                     (resolve @state)))
           headers (ws-headers config)
           opts (if headers #js {:headers headers} #js {})]
       (try
         (let [sock (ws/WebSocket. url opts)]
           (swap! state assoc :ws sock)
           (.on sock "open"
                (fn []
                  (swap! state assoc :opened true)
                  (done! {})))
           (.on sock "unexpected-response"
                (fn [_req res]
                  (done! {:http-status (.-statusCode res)})))
           (.on sock "error"
                (fn [err]
                  (swap! state assoc :error (str (.-message err)))))
           (.on sock "close"
                (fn [code reason]
                  (swap! state assoc :closed true
                         :close-code code
                         :close-reason (if reason (.toString reason) nil))
                  (done! {})))
           (js/setTimeout #(done! {}) connect-timeout-ms))
         (catch :default e
           (done! {:error (str (.-message e))})))))))

(defn- healthcheck
  "Returns a promise resolving to {:ok? bool :status int-or-nil}."
  [config]
  (let [url (str (http-base config) "/health")
        timeout (timer healthcheck-timeout-ms)
        fetch (-> (js/fetch url)
                  (.then (fn [res] {:ok? (.-ok res) :status (.-status res)}))
                  (.catch (fn [_] {:ok? false :status nil})))]
    (-> (js/Promise.race #js [fetch timeout])
        (.then (fn [r] (if (= r :timeout) {:ok? false :status nil} r))))))

(defn- crash-note
  "If a healthcheck failed after a test, returns a string to append to the
   finding description and bumps severity to :critical via the caller."
  [hc]
  (when-not (:ok? hc)
    (str " Post-test healthcheck failed (status=" (pr-str (:status hc)) "); "
         "treating as server crash.")))

(defn- bump-on-crash [finding hc]
  (if-let [note (crash-note hc)]
    (-> finding
        (assoc :severity :critical)
        (update :description str note))
    finding))

(defn- safely
  "Runs (f) returning its promise; on any thrown exception or rejection,
   resolves to {:probe-error <message>} so a single test never aborts the
   whole probe."
  [test-name f]
  (-> (p/do (f))
      (p/catch (fn [e]
                 {:probe-error (str test-name ": " (.-message e))}))))

(defn test-unauth-connection
  "Attempt to open a WS connection without auth. Server should reject during
   upgrade (HTTP 401) or close immediately with a 4xxx/1xxx code. If the
   connection opens and stays open, that's a :high finding."
  [config]
  (let [no-auth-cfg (dissoc config :session-cookie :login-cookie)
        url (collab-url no-auth-cfg)]
    (p/let [conn (attempt-connect url no-auth-cfg)]
      (close-quietly (:ws conn))
      (cond
        (and (:opened conn) (not (:closed conn)))
        (f/make-finding
         {:category :websocket
          :title "WebSocket accepts unauthenticated connections"
          :severity :high
          :endpoint url
          :description (str "Connected to a collaboration channel without any "
                            "session cookie and the server did not close the "
                            "connection. Expected upgrade rejection (401) or "
                            "immediate close.")
          :evidence {:opened true :closed (:closed conn)
                     :close-code (:close-code conn)
                     :http-status (:http-status conn)}
          :repro [(str "wscat -n " url)
                  "Observe: connection stays open without Cookie header"]
          :recommendation "Reject WS upgrade with 401 when no valid session_id cookie is present."})

        :else nil))))

(defn- send-frame [sock data]
  (try
    (.send sock data)
    true
    (catch :default _ false)))

(defn- random-bytes [n]
  (let [arr (js/Uint8Array. n)]
    (doseq [i (range n)]
      (aset arr i (mod i 251)))
    arr))

(defn- info-no-auth [test-name url]
  (f/make-finding
   {:category :websocket
    :title (str "Skipped " test-name " (no session cookie)")
    :severity :info
    :endpoint url
    :description (str "Cannot run " test-name " without an authenticated "
                      "session. Bootstrap via the auth probe or provide "
                      ":session-cookie in config.")
    :recommendation "Re-run after running the auth probe to obtain a session cookie."}))

(defn- info-no-seed-doc [test-name url reason]
  (f/make-finding
   {:category :websocket
    :title (str "Skipped " test-name " (no seeded wiki doc)")
    :severity :info
    :endpoint url
    :description (str "Cannot run " test-name " because the WebSocket seed "
                      "step did not produce a usable wiki doc. Reason: "
                      reason ". Without a real room id every frame test would "
                      "hit a 403/non-existent surface, which masks the real "
                      "validation behavior.")
    :recommendation "Seed the workspace so /api/documents?type=wiki returns a row, or grant the probe session permission to POST /api/documents."}))

(defn- crash-detected? [{:keys [closed close-code]}]
  (and closed
       (not (contains? #{1000 1001 1005 nil} close-code))))

(defn- parse-json-safe [s]
  (try
    (js->clj (js/JSON.parse s) :keywordize-keys true)
    (catch :default _ nil)))

(defn- truncate [s n]
  (if (and s (> (count s) n)) (subs s 0 n) (or s "")))

(defn- pick-wiki-id
  "Returns the id of the first wiki the session can see in a
   GET /api/documents?type=wiki response, or nil."
  [body-str]
  (let [docs (parse-json-safe body-str)]
    (when (sequential? docs)
      (->> docs
           (filter (fn [d] (= "wiki" (:document_type d))))
           (keep :id)
           first))))

(defn- list-wikis! [config]
  (http/request
   {:method :get
    :url (str (http-base config) "/api/documents?type=wiki")
    :cookie-jar (:session-jar config)
    :timeout-ms 5000}))

(defn- create-wiki!
  "POSTs a fresh wiki under the admin session. Requires :csrf-token in config
   because /api/documents goes through conditionalCsrf."
  [config]
  (let [title (str "shipshapesec-ws-probe-" (.now js/Date))
        csrf (:csrf-token config)]
    (http/request
     {:method :post
      :url (str (http-base config) "/api/documents")
      :headers (cond-> {}
                 csrf (assoc "x-csrf-token" csrf))
      :body {:title title :document_type "wiki"}
      :cookie-jar (:session-jar config)
      :timeout-ms 5000})))

(defn- discover-or-create-doc!
  "Tries to reuse an existing wiki the admin session can read; falls back to
   creating one. Returns a promise of
   {:ok? :doc-id :doc-type :source :error}."
  [config]
  (cond
    (nil? (:session-jar config))
    (p/resolved {:ok? false
                 :error {:phase :precheck
                         :reason :no-session-jar}})

    :else
    (p/let [list-resp (list-wikis! config)]
      (cond
        (not= 200 (:status list-resp))
        {:ok? false
         :error {:phase :list
                 :status (:status list-resp)
                 :body (truncate (:body list-resp) 200)}}

        :else
        (if-let [existing-id (pick-wiki-id (:body list-resp))]
          {:ok? true
           :doc-id existing-id
           :doc-type default-doc-type
           :source :existing}
          (p/let [create-resp (create-wiki! config)]
            (cond
              (not= 201 (:status create-resp))
              {:ok? false
               :error {:phase :create
                       :status (:status create-resp)
                       :body (truncate (:body create-resp) 200)}}

              :else
              (if-let [new-id (:id (parse-json-safe (:body create-resp)))]
                {:ok? true
                 :doc-id new-id
                 :doc-type default-doc-type
                 :source :created}
                {:ok? false
                 :error {:phase :create-parse
                         :body (truncate (:body create-resp) 200)}}))))))))

(defn- preflight-connect!
  "Opens a WS to the resolved doc and resolves to {:ok? :details}. Bounded
   by preflight-timeout-ms so a hung upgrade can't block bootstrap."
  [config]
  (let [url (collab-url config)
        race (p/race [(attempt-connect url config)
                      (p/then (timer preflight-timeout-ms)
                              (fn [_] {:opened false :timeout? true}))])]
    (p/let [conn race]
      (close-quietly (:ws conn))
      {:ok? (boolean (:opened conn))
       :details (select-keys conn [:opened :closed :close-code
                                   :http-status :error :timeout?])})))

(defn bootstrap-doc!
  "Public entry point: discover-or-create a wiki doc the WebSocket probes
   can target, then verify a preflight upgrade succeeds. Returns a promise
   of {:ok? :doc-id :doc-type :source :preflight :error}. The runner uses
   the result to thread :ws-doc-id / :ws-doc-type into the probe config;
   on failure the WS sub-tests emit `info-no-seed-doc` findings rather
   than fuzzing a fake UUID."
  [config]
  (p/let [seed (discover-or-create-doc! config)]
    (if-not (:ok? seed)
      seed
      (p/let [config' (assoc config
                             :ws-doc-id (:doc-id seed)
                             :ws-doc-type (:doc-type seed))
              pf (preflight-connect! config')]
        (if (:ok? pf)
          (assoc seed :preflight (:details pf))
          {:ok? false
           :doc-id (:doc-id seed)
           :doc-type (:doc-type seed)
           :source (:source seed)
           :error {:phase :preflight :details (:details pf)}})))))

(defn- send-and-watch
  "Sends a sequence of [label data] pairs on a fresh connection, waiting
   settle-ms between sends. Returns {:opened ... :still-open? ... :close-code
   ... :close-reason ... :sent labels-sent}."
  [config payloads]
  (p/create
   (fn [resolve _reject]
     (let [url (collab-url config)
           state (atom {:opened false :closed false :close-code nil
                        :close-reason nil :sent [] :error nil})
           done? (atom false)
           done! (fn []
                   (when-not @done?
                     (reset! done? true)
                     (resolve @state)))
           headers (ws-headers config)
           opts (if headers #js {:headers headers} #js {})
           sock (ws/WebSocket. url opts)]
       (.on sock "error" (fn [err] (swap! state assoc :error (str (.-message err)))))
       (.on sock "close"
            (fn [code reason]
              (swap! state assoc :closed true
                     :close-code code
                     :close-reason (if reason (.toString reason) nil))
              (done!)))
       (.on sock "open"
            (fn []
              (swap! state assoc :opened true)
              (p/let [_ (reduce
                         (fn [acc [label data]]
                           (-> acc
                               (p/then (fn [_]
                                         (when (= (.-readyState sock) open-state)
                                           (send-frame sock data)
                                           (swap! state update :sent conj label))
                                         (timer settle-ms)))))
                         (p/resolved :start)
                         payloads)
                      _ (timer settle-ms)]
                (swap! state assoc :still-open?
                       (= (.-readyState sock) open-state))
                (close-quietly sock)
                ;; Some servers close cleanly during teardown; resolve after settle.
                (p/let [_ (timer settle-ms)]
                  (done!)))))
       (js/setTimeout #(do (close-quietly sock) (done!)) (* 4 connect-timeout-ms))))))

(defn test-malformed-frames
  "Send: random bytes that aren't valid Yjs sync, a JSON text frame to a
   binary-expecting channel, and an empty frame. Server should close cleanly
   or ignore. If healthcheck fails afterward, that's :critical."
  [config]
  (let [url (collab-url config)]
    (cond
      (not (session-cookie config))
      (p/resolved (info-no-auth "test-malformed-frames" url))

      (not (resolved-doc-id config))
      (p/resolved (info-no-seed-doc "test-malformed-frames" url
                                    "no :ws-doc-id resolved during bootstrap"))

      :else
      (p/let [payloads [[:random-bytes (random-bytes 64)]
                        [:json-text "{\"type\":\"sync\",\"payload\":\"nope\"}"]
                        [:empty (js/Uint8Array. 0)]]
              result (send-and-watch config payloads)
              hc (healthcheck config)]
        (cond
          (crash-detected? result)
          (bump-on-crash
           (f/make-finding
            {:category :websocket
             :title "Server closed connection with abnormal code on malformed frames"
             :severity :medium
             :endpoint url
             :description (str "Sent random bytes, a JSON text frame, and an "
                               "empty frame. Server closed with code "
                               (pr-str (:close-code result)) ".")
             :evidence (select-keys result [:close-code :close-reason :sent])
             :repro ["Open authenticated WS to /collaboration/<type>:<uuid>"
                     "Send 64 random bytes as a binary frame"
                     "Send a JSON-text frame"
                     "Send an empty frame"]
             :recommendation "Validate Yjs sync frames and close with 1003 (unsupported data) on schema violation."})
           hc)

          (not (:ok? hc))
          (f/make-finding
           {:category :websocket
            :title "Server health degraded after malformed-frame fuzzing"
            :severity :critical
            :endpoint url
            :description (str "After sending random/empty/JSON frames the "
                              "health endpoint returned "
                              (pr-str (:status hc)) ".")
            :evidence {:close-code (:close-code result)
                       :status (:status hc)
                       :sent (:sent result)}
            :repro ["Send malformed binary + JSON + empty frames"
                    "Then GET <target>/health"
                    "Observe non-200 status"]
            :recommendation "Wrap frame handling in try/catch and never let parse errors propagate to the event loop."})

          :else nil)))))

(defn- bytes-of-size [n]
  (let [arr (js/Uint8Array. n)]
    (.fill arr 65)
    arr))

(defn test-oversized-frames
  "Progressively larger binary frames (1KB -> 10MB). Frames >1MB accepted
   without rejection is :medium (DoS surface). Server crash mid-test is :critical."
  [config]
  (let [url (collab-url config)]
    (cond
      (not (session-cookie config))
      (p/resolved (info-no-auth "test-oversized-frames" url))

      (not (resolved-doc-id config))
      (p/resolved (info-no-seed-doc "test-oversized-frames" url
                                    "no :ws-doc-id resolved during bootstrap"))

      :else
      (p/let [payloads (mapv (fn [n] [n (bytes-of-size n)]) size-progression)
              result (send-and-watch config payloads)
              hc (healthcheck config)
              biggest-sent (when (seq (:sent result)) (apply max (:sent result)))]
        (cond
          (crash-detected? result)
          (bump-on-crash
           (f/make-finding
            {:category :websocket
             :title "Server crashed during oversized-frame progression"
             :severity :critical
             :endpoint url
             :description (str "Connection closed with code "
                               (pr-str (:close-code result))
                               " while sending frames up to "
                               (pr-str biggest-sent) " bytes.")
             :evidence {:sizes-sent (:sent result)
                        :close-code (:close-code result)}
             :repro ["Open authenticated WS"
                     "Send binary frames at 1KB, 100KB, 1MB, 10MB"
                     "Observe abnormal close"]
             :recommendation "Enforce maxPayload on the WebSocket server and reject with code 1009 before processing."})
           hc)

          (and biggest-sent (>= biggest-sent mb-threshold) (:still-open? result))
          (f/make-finding
           {:category :websocket
            :title "WebSocket accepts oversized frames without rejection"
            :severity :medium
            :endpoint url
            :description (str "Server accepted a frame of "
                              biggest-sent
                              " bytes without closing. Frames over 1MB should "
                              "be rejected to bound memory and avoid DoS.")
            :evidence {:sizes-sent (:sent result)
                       :still-open true}
            :repro ["Open authenticated WS"
                    "Send a 1MB binary frame"
                    "Observe: connection stays open, no 1009 close"]
            :recommendation "Set maxPayload <= 1MB on WebSocketServer."})

          :else nil)))))

(defn test-unexpected-message-types
  "Text frame where binary expected, oversized ping payload, rapid ping flood.
   Just documents observed behavior — :info unless server crashes."
  [config]
  (let [url (collab-url config)]
    (cond
      (not (session-cookie config))
      (p/resolved (info-no-auth "test-unexpected-message-types" url))

      (not (resolved-doc-id config))
      (p/resolved (info-no-seed-doc "test-unexpected-message-types" url
                                    "no :ws-doc-id resolved during bootstrap"))

      :else
      ;; Ping-flood is intentionally omitted; running 100 pings/sec for 5s in a
      ;; probe burns the rate limiter and risks IP bans on live targets. The
      ;; rate-limit surface is already covered by the auth probe.
      (p/let [payloads [[:text-as-binary "hello-from-the-fuzzer"]
                        [:oversized-ping (bytes-of-size 256)]]
              result (send-and-watch config payloads)
              hc (healthcheck config)]
        (cond
          (crash-detected? result)
          (bump-on-crash
           (f/make-finding
            {:category :websocket
             :title "Server closed abnormally on unexpected message types"
             :severity :medium
             :endpoint url
             :description (str "Sent a JSON text frame and a 256-byte binary frame "
                               "(used in place of a non-spec ping). Server closed "
                               "with code " (pr-str (:close-code result)) ".")
             :evidence {:close-code (:close-code result) :sent (:sent result)}
             :repro ["Send a text frame to a binary-expecting channel"
                     "Send a 256-byte binary frame"]
             :recommendation "Ignore unsupported frame types or close cleanly with 1003."})
           hc)

          :else
          (f/make-finding
           {:category :websocket
            :title "WebSocket unexpected-type behavior recorded"
            :severity :info
            :endpoint url
            :description (str "Text and oversized frames did not crash the server. "
                              "Behavior: " (pr-str result))
            :evidence (select-keys result [:closed :close-code :sent])
            :recommendation "No action required; informational baseline."}))))))

(defn test-non-existent-doc
  "Connect to /collaboration/wiki:00000000-... and note behavior. The current
   server auto-creates Yjs docs on access; if it ever changes to reject or
   leak existing state, surface that here."
  [config]
  (let [url (collab-url config default-doc-type nonexistent-doc-id)]
    (if-not (session-cookie config)
      (p/resolved (info-no-auth "test-non-existent-doc" url))
      (p/let [conn (attempt-connect url config)]
        (close-quietly (:ws conn))
        (cond
          (= 403 (:http-status conn))
          (f/make-finding
           {:category :websocket
            :title "Non-existent document returns 403 on collaboration upgrade"
            :severity :info
            :endpoint url
            :description (str "Server returned HTTP 403 for a doc UUID that "
                              "doesn't exist. This is acceptable behavior.")
            :evidence {:http-status 403}
            :recommendation "No action required."})

          (and (:opened conn) (not (:closed conn)))
          (f/make-finding
           {:category :websocket
            :title "Non-existent document accepts WS connection"
            :severity :info
            :endpoint url
            :description (str "Server opened a collaboration session for a "
                              "doc UUID that doesn't exist. This is by design "
                              "for Yjs auto-create, but should be verified "
                              "against expected access control.")
            :evidence {:opened true}
            :recommendation "Confirm intentional: workspace membership check is run for all collab upgrades."})

          :else nil)))))

(defn- secure-rejection?
  "True when a connection outcome looks like server-side push-back.
   Deliberately accepts a range of signals — upgrade 4xx/5xx OR any
   non-clean close code — because servers express rate-limit policy with
   different codes (1008 policy, 1011 server error, 4xxx app-defined).
   Hardcoding 1008 would make this brittle to refactors and to other
   compliant rate-limit strategies."
  [{:keys [opened closed close-code http-status]}]
  (or (and http-status (>= http-status 400))
      (and closed (some? close-code)
           (not (contains? #{1000 1001 1005} close-code)))
      (and (not opened) (nil? http-status))))

(defn test-ws-connection-burst
  "Opens `conn-burst-count` connections in parallel. A healthy server
   should reject at least some (upgrade rejection or close with a
   policy/rate-limit code). All-accepted is a :medium DoS surface."
  [config]
  (let [url (collab-url config)]
    (cond
      (not (session-cookie config))
      (p/resolved (info-no-auth "test-ws-connection-burst" url))

      (not (resolved-doc-id config))
      (p/resolved (info-no-seed-doc "test-ws-connection-burst" url
                                    "no :ws-doc-id resolved during bootstrap"))

      :else
      (p/let [conns (p/all (repeatedly conn-burst-count
                                       #(attempt-connect url config)))
              _ (timer settle-ms)
              hc (healthcheck config)]
        (doseq [c conns] (close-quietly (:ws c)))
        (let [rejected (count (filter secure-rejection? conns))
              opened (count (filter :opened conns))
              still-open (count (filter (fn [c] (and (:opened c) (not (:closed c))))
                                        conns))
              codes (frequencies (keep :close-code conns))
              statuses (frequencies (keep :http-status conns))
              evidence {:attempted conn-burst-count
                        :opened opened
                        :rejected rejected
                        :still-open still-open
                        :close-codes codes
                        :http-statuses statuses}]
          (cond
            (not (:ok? hc))
            (f/make-finding
             {:category :websocket
              :title "Server health degraded after WS connection burst"
              :severity :critical
              :endpoint url
              :description (str "After opening " conn-burst-count
                                " concurrent WS connections the health "
                                "endpoint returned " (pr-str (:status hc)) ".")
              :evidence (assoc evidence :health-status (:status hc))
              :repro [(str "Open " conn-burst-count " concurrent WS upgrades to " url)
                      "GET <target>/health"
                      "Observe non-200 status"]
              :recommendation "Cap concurrent collaboration upgrades per IP and reject the excess at the HTTP layer before allocating a Yjs document."})

            (zero? rejected)
            (f/make-finding
             {:category :websocket
              :title "WebSocket accepts a connection burst without throttling"
              :severity :medium
              :endpoint url
              :description (str conn-burst-count " concurrent WS upgrades "
                                "all completed with no rejection or policy "
                                "close. Sensitive endpoints should bound "
                                "connection rate per IP.")
              :evidence evidence
              :repro [(str "Open " conn-burst-count " concurrent WS upgrades to " url)
                      "Observe: zero non-clean closes and zero upgrade rejections"]
              :recommendation "Apply an IP-scoped connection limiter to the /collaboration/* upgrade. Reject excess upgrades with HTTP 429 or close with a policy/1008 frame; the exact code is implementation choice."})

            :else
            (f/make-finding
             {:category :websocket
              :title "WebSocket connection burst observed throttling"
              :severity :info
              :endpoint url
              :description (str rejected " of " conn-burst-count
                                " upgrade attempts were rejected or closed "
                                "with a non-clean code. Rate-limit signal present.")
              :evidence evidence
              :recommendation "No action required; baseline of throttling behavior recorded."})))))))

(defn- msg-burst-and-watch
  "Opens one connection, sends `msg-burst-count` small valid-ish binary
   frames as fast as possible, waits `burst-window-ms`, then resolves to
   {:opened :still-open? :sends-attempted :closed :close-code :close-reason}."
  [config]
  (p/create
   (fn [resolve _reject]
     (let [url (collab-url config)
           state (atom {:opened false :still-open? false :closed false
                        :sends-attempted 0 :close-code nil :close-reason nil})
           done? (atom false)
           done! (fn []
                   (when-not @done?
                     (reset! done? true)
                     (resolve @state)))
           headers (ws-headers config)
           opts (if headers #js {:headers headers} #js {})
           sock (ws/WebSocket. url opts)
           ;; A valid-looking Yjs sync-step-1 prefix: varint message-type 0,
           ;; varint sub-type 0. The server may parse further bytes; that's
           ;; fine because we're testing rate, not correctness.
           payload (js/Uint8Array. #js [0 0])]
       (.on sock "error" (fn [_] nil))
       (.on sock "close"
            (fn [code reason]
              (swap! state assoc :closed true
                     :close-code code
                     :close-reason (if reason (.toString reason) nil))
              (done!)))
       (.on sock "open"
            (fn []
              (swap! state assoc :opened true)
              (dotimes [_ msg-burst-count]
                (when (= (.-readyState sock) open-state)
                  (send-frame sock payload)
                  (swap! state update :sends-attempted inc)))
              (p/let [_ (timer burst-window-ms)]
                (swap! state assoc :still-open?
                       (= (.-readyState sock) open-state))
                (close-quietly sock)
                (p/let [_ (timer settle-ms)]
                  (done!)))))
       (js/setTimeout #(do (close-quietly sock) (done!))
                      (+ burst-window-ms (* 4 connect-timeout-ms)))))))

(defn test-ws-message-burst
  "Sends `msg-burst-count` valid-ish frames on one connection within
   `burst-window-ms`. A healthy server should either drop frames or close
   the socket with a non-clean code. Still-open afterward is :medium."
  [config]
  (let [url (collab-url config)]
    (cond
      (not (session-cookie config))
      (p/resolved (info-no-auth "test-ws-message-burst" url))

      (not (resolved-doc-id config))
      (p/resolved (info-no-seed-doc "test-ws-message-burst" url
                                    "no :ws-doc-id resolved during bootstrap"))

      :else
      (p/let [result (msg-burst-and-watch config)
              hc (healthcheck config)]
        (let [evidence (select-keys result [:opened :still-open? :closed
                                            :close-code :close-reason
                                            :sends-attempted])]
          (cond
            (not (:ok? hc))
            (f/make-finding
             {:category :websocket
              :title "Server health degraded after WS message burst"
              :severity :critical
              :endpoint url
              :description (str "After sending " (:sends-attempted result)
                                " frames in <" burst-window-ms "ms the "
                                "health endpoint returned "
                                (pr-str (:status hc)) ".")
              :evidence (assoc evidence :health-status (:status hc))
              :repro ["Open authenticated WS"
                      (str "Send " msg-burst-count " small binary frames as fast as possible")
                      "GET <target>/health"]
              :recommendation "Wrap message handling so per-conn flooding cannot stall the event loop. A per-conn rate limiter that drops or closes is the standard mitigation."})

            ;; :still-open? is captured BEFORE our teardown close, so it's
            ;; the real "did the server throttle?" signal. :closed only
            ;; reflects our own close-quietly during teardown.
            (and (:opened result) (:still-open? result))
            (f/make-finding
             {:category :websocket
              :title "WebSocket per-connection message rate not bounded"
              :severity :medium
              :endpoint url
              :description (str (:sends-attempted result)
                                " frames in <" burst-window-ms "ms left the "
                                "connection open with no throttle signal. "
                                "Per-connection message rate should be capped.")
              :evidence evidence
              :repro ["Open authenticated WS"
                      (str "Send " msg-burst-count " small binary frames in <1s")
                      "Observe: connection stays open, no policy close"]
              :recommendation "Track messages-per-second per connection and close with a policy code (1008) or drop frames after the cap. The exact code is implementation choice."})

            :else
            (f/make-finding
             {:category :websocket
              :title "WebSocket message burst observed throttling"
              :severity :info
              :endpoint url
              :description (str (:sends-attempted result)
                                " frames triggered closure with code "
                                (pr-str (:close-code result))
                                ". Rate-limit signal present.")
              :evidence evidence
              :recommendation "No action required; baseline of throttling behavior recorded."})))))))

(defn- valid-finding? [x]
  (and (map? x) (not (contains? x :probe-error)) (f/valid? x)))

(defn run-probe
  "Runs all WebSocket tests sequentially and returns a Promise resolving to
   a seq of valid finding maps. Each test is wrapped so a single failure
   doesn't abort the probe. Rate-limit probes run LAST because they burn
   the server's per-IP budget and would skew earlier tests if reordered."
  [config]
  (p/let [r1 (safely "test-unauth-connection" #(test-unauth-connection config))
          r2 (safely "test-malformed-frames" #(test-malformed-frames config))
          r3 (safely "test-oversized-frames" #(test-oversized-frames config))
          r4 (safely "test-unexpected-message-types" #(test-unexpected-message-types config))
          r5 (safely "test-non-existent-doc" #(test-non-existent-doc config))
          r6 (safely "test-ws-message-burst" #(test-ws-message-burst config))
          r7 (safely "test-ws-connection-burst" #(test-ws-connection-burst config))]
    (filter valid-finding? [r1 r2 r3 r4 r5 r6 r7])))
