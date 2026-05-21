(ns shipshape.probes.websocket
  (:require ["ws" :as ws]
            [promesa.core :as p]
            [shipshape.finding :as f]))

(def ^:private default-doc-type "wiki")
(def ^:private default-doc-id "00000000-0000-4000-8000-000000000000")
(def ^:private open-state 1)
(def ^:private connect-timeout-ms 3000)
(def ^:private settle-ms 300)
(def ^:private healthcheck-timeout-ms 2000)
(def ^:private size-progression [1024 102400 1048576 10485760])
(def ^:private mb-threshold 1048576)

(defn- ws-base [config]
  (or (:ws config) "ws://localhost:3000"))

(defn- http-base [config]
  (or (:target config) "http://localhost:3000"))

(defn- collab-url
  ([config] (collab-url config default-doc-type default-doc-id))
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

(defn- crash-detected? [{:keys [closed close-code]}]
  (and closed
       (not (contains? #{1000 1001 1005 nil} close-code))))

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
    (if-not (session-cookie config)
      (p/resolved (info-no-auth "test-malformed-frames" url))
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
    (if-not (session-cookie config)
      (p/resolved (info-no-auth "test-oversized-frames" url))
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
    (if-not (session-cookie config)
      (p/resolved (info-no-auth "test-unexpected-message-types" url))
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
  (let [url (collab-url config default-doc-type default-doc-id)]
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

(defn- valid-finding? [x]
  (and (map? x) (not (contains? x :probe-error)) (f/valid? x)))

(defn run-probe
  "Runs all WebSocket tests sequentially and returns a Promise resolving to
   a seq of valid finding maps. Each test is wrapped so a single failure
   doesn't abort the probe."
  [config]
  (p/let [r1 (safely "test-unauth-connection" #(test-unauth-connection config))
          r2 (safely "test-malformed-frames" #(test-malformed-frames config))
          r3 (safely "test-oversized-frames" #(test-oversized-frames config))
          r4 (safely "test-unexpected-message-types" #(test-unexpected-message-types config))
          r5 (safely "test-non-existent-doc" #(test-non-existent-doc config))]
    (filter valid-finding? [r1 r2 r3 r4 r5])))
