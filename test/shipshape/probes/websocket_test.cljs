(ns shipshape.probes.websocket-test
  (:require ["http" :as http]
            ["ws" :as ws]
            [clojure.test :as t :refer [deftest is testing run-tests async]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.probes.websocket :as probe]))

(def ^:private good-cookie "session_id=valid-test-session")

(defn- make-http-server
  "Returns a Node http.Server that always answers /health with 200 when
   :healthy? is true, 500 otherwise. The flag is read each request so tests
   can flip it to simulate a crash."
  [healthy?-atom]
  (.createServer http
                 (fn [req res]
                   (if (and (= (.-url req) "/health") @healthy?-atom)
                     (do (.writeHead res 200 #js {"Content-Type" "text/plain"})
                         (.end res "OK"))
                     (do (.writeHead res 500)
                         (.end res "down"))))))

(defn- listen
  "Returns a promise that resolves to the bound port number."
  [server]
  (p/create
   (fn [resolve _reject]
     (.listen server 0 "127.0.0.1"
              (fn []
                (resolve (.-port (.address server))))))))

(defn- close-server [server]
  (p/create
   (fn [resolve _reject]
     (.close server (fn [] (resolve :closed))))))

(defn- attach-good-wss
  "Well-behaved server: requires session_id cookie, rejects oversized frames
   with code 1009, ignores malformed input cleanly."
  [server]
  (let [wss (ws/WebSocketServer. #js {:noServer true :maxPayload 1048576})]
    (.on server "upgrade"
         (fn [req socket head]
           (let [cookie (or (-> req .-headers .-cookie) "")]
             (if-not (.includes cookie "session_id=")
               (do (.write socket "HTTP/1.1 401 Unauthorized\r\n\r\n")
                   (.destroy socket))
               (.handleUpgrade wss req socket head
                               (fn [s] (.emit wss "connection" s req)))))))
    (.on wss "connection"
         (fn [s]
           (.on s "message"
                (fn [_data]
                  ;; Ignore malformed frames silently — well-behaved.
                  nil))
           (.on s "error" (fn [_] nil))))
    wss))

(defn- attach-buggy-wss
  "Buggy server: lets unauthenticated clients connect, accepts oversized
   frames without any maxPayload, and crashes (closes 1011) on malformed
   binary frames. Also flips the http health flag when it crashes."
  [server healthy?-atom]
  (let [wss (ws/WebSocketServer. #js {:noServer true})]
    (.on server "upgrade"
         (fn [req socket head]
           (.handleUpgrade wss req socket head
                           (fn [s] (.emit wss "connection" s req)))))
    (.on wss "connection"
         (fn [s]
           (.on s "message"
                (fn [data]
                  (let [len (.-length data)]
                    ;; Simulate a crash on the first random-bytes frame:
                    ;; small binary frame that isn't a varuint sync header.
                    (when (and (<= len 128)
                               (not (zero? len))
                               (not= 0 (aget data 0)))
                      (reset! healthy?-atom false)
                      (try (.close s 1011 "boom") (catch :default _))))))
           (.on s "error" (fn [_] nil))))
    wss))

(def ^:private stub-doc-id "11111111-1111-4111-8111-111111111111")

(defn- run-with-server
  "Boots an http server, attaches (attach-fn server) to it, runs (f config),
   then tears down. Resolves to the result of (f config). Injects a stub
   `:ws-doc-id` so frame-validation sub-tests don't skip — tests that need
   to exercise the no-seed-doc skip path strip the key explicitly."
  [attach-fn f]
  (let [healthy? (atom true)
        server (make-http-server healthy?)]
    (attach-fn server healthy?)
    (p/let [port (listen server)
            cfg {:target (str "http://127.0.0.1:" port)
                 :ws (str "ws://127.0.0.1:" port)
                 :session-cookie good-cookie
                 :ws-doc-id stub-doc-id
                 :ws-doc-type "wiki"}]
      (-> (f cfg)
          (p/finally (fn [_ _] (close-server server)))))))

(deftest unauth-probe-good-server
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg] (probe/run-probe cfg)))
        (.then (fn [findings]
                 (testing "well-behaved server emits no :high unauth finding"
                   (is (every? f/valid? findings))
                   (is (not-any? (fn [f] (and (= :websocket (:category f))
                                              (= :high (:severity f))
                                              (re-find #"unauthenticated"
                                                       (:title f))))
                                 findings)))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest unauth-probe-buggy-server-flags-open-channel
  (async done
    (-> (run-with-server
         (fn [server h] (attach-buggy-wss server h))
         (fn [cfg]
           ;; Strip cookie to simulate unauth attempt against a server that
           ;; (buggily) lets us in.
           (probe/test-unauth-connection! (dissoc cfg :session-cookie))))
        (.then (fn [finding]
                 (testing "buggy server with no auth check raises :high finding"
                   (is (some? finding))
                   (is (f/valid? finding))
                   (is (= :high (:severity finding)))
                   (is (= :websocket (:category finding))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest oversized-frames-buggy-server-flags-medium
  (async done
    (-> (run-with-server
         (fn [server _h]
           ;; Buggy variant that accepts any size and never crashes:
           (let [wss (ws/WebSocketServer. #js {:noServer true})]
             (.on server "upgrade"
                  (fn [req socket head]
                    (.handleUpgrade wss req socket head
                                    (fn [s] (.emit wss "connection" s req)))))
             (.on wss "connection"
                  (fn [s]
                    (.on s "message" (fn [_] nil))
                    (.on s "error" (fn [_] nil))))))
         (fn [cfg] (probe/test-oversized-frames! cfg)))
        (.then (fn [finding]
                 (testing "server with no maxPayload triggers :medium DoS finding"
                   (is (some? finding) "expected a finding for oversized acceptance")
                   (when finding
                     (is (f/valid? finding))
                     (is (= :medium (:severity finding)))
                     (is (re-find #"oversized" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest malformed-frames-buggy-server-detects-crash
  (async done
    (-> (run-with-server
         (fn [server h] (attach-buggy-wss server h))
         (fn [cfg] (probe/test-malformed-frames! cfg)))
        (.then (fn [finding]
                 (testing "crash + failed healthcheck escalates to :critical"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :critical (:severity finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest run-probe-returns-promise-of-findings
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg] (probe/run-probe cfg)))
        (.then (fn [findings]
                 (testing "run-probe returns a seq of valid finding maps"
                   (is (seqable? findings))
                   (is (every? f/valid? findings)))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest no-auth-skips-emit-info
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg]
           ;; No session cookie -> auth-required tests should emit :info findings.
           (probe/test-malformed-frames! (dissoc cfg :session-cookie))))
        (.then (fn [finding]
                 (testing "no session cookie produces :info skip finding"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :info (:severity finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest no-seed-doc-skips-emit-info
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg]
           ;; Strip :ws-doc-id to simulate a bootstrap failure -> sub-test
           ;; should skip with a dedicated :info finding (not silently pass
           ;; against a fake UUID).
           (probe/test-malformed-frames! (dissoc cfg :ws-doc-id))))
        (.then (fn [finding]
                 (testing "no :ws-doc-id produces :info skip finding"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :info (:severity finding)))
                     (is (re-find #"no seeded wiki doc" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(defn- make-documents-api-server
  "Builds a single http server with combined /health + /api/documents stub
   routing so test responses never collide with another listener.
   `mode` controls the GET shape: :empty -> [], :populated -> one wiki row."
  [mode]
  (.createServer
   http
   (fn [req res]
     (let [url (str (.-url req))
           method (str (.-method req))
           cookie (or (-> req .-headers .-cookie) "")]
       (cond
         (= url "/health")
         (do (.writeHead res 200 #js {"Content-Type" "text/plain"})
             (.end res "OK"))

         (and (= method "GET") (.startsWith url "/api/documents"))
         (if (.includes cookie "session_id=")
           (do (.writeHead res 200 #js {"Content-Type" "application/json"})
               (.end res
                     (case mode
                       :empty "[]"
                       :populated
                       (str "[{\"id\":\"" stub-doc-id
                            "\",\"document_type\":\"wiki\"}]")
                       "[]")))
           (do (.writeHead res 401) (.end res "no auth")))

         (and (= method "POST") (= url "/api/documents"))
         (if (.includes cookie "session_id=")
           (do (.writeHead res 201 #js {"Content-Type" "application/json"})
               (.end res (str "{\"id\":\"" stub-doc-id "\"}")))
           (do (.writeHead res 401) (.end res "no auth")))

         :else
         (do (.writeHead res 404) (.end res "not found")))))))

(defn- attach-permissive-wss
  "Attaches a permissive ws upgrade handler so preflight-connect resolves
   with :opened true regardless of cookie/path. Used by bootstrap tests
   that exercise the discover/create flow rather than the upgrade itself."
  [server]
  (let [wss (ws/WebSocketServer. #js {:noServer true})]
    (.on server "upgrade"
         (fn [req socket head]
           (.handleUpgrade wss req socket head
                           (fn [s] (.emit wss "connection" s req)))))
    wss))

(defn- make-bootstrap-cfg [port]
  {:target (str "http://127.0.0.1:" port)
   :ws (str "ws://127.0.0.1:" port)
   :session-jar (atom {(str "127.0.0.1:" port)
                       {"session_id" {:value "valid-test-session"
                                      :attrs {}}}})
   :session-cookie good-cookie
   :csrf-token "stub-csrf"})

(deftest bootstrap-doc-reuses-existing-wiki
  (async done
    (let [server (make-documents-api-server :populated)]
      (attach-permissive-wss server)
      (-> (p/let [port (listen server)
                  cfg (make-bootstrap-cfg port)
                  result (probe/bootstrap-doc! cfg)]
            (testing "discover path returns the existing doc id"
              (is (:ok? result))
              (is (= stub-doc-id (:doc-id result)))
              (is (= "wiki" (:doc-type result)))
              (is (= :existing (:source result)))
              (is (:preflight result))))
          (p/finally (fn [_ _] (close-server server)))
          (.then (fn [_] (done)))
          (.catch (fn [e]
                    (is (nil? e) (str "promise rejected: " e))
                    (done)))))))

(deftest bootstrap-doc-creates-when-list-empty
  (async done
    (let [server (make-documents-api-server :empty)]
      (attach-permissive-wss server)
      (-> (p/let [port (listen server)
                  cfg (make-bootstrap-cfg port)
                  result (probe/bootstrap-doc! cfg)]
            (testing "create path returns the newly created doc id"
              (is (:ok? result))
              (is (= stub-doc-id (:doc-id result)))
              (is (= :created (:source result)))))
          (p/finally (fn [_ _] (close-server server)))
          (.then (fn [_] (done)))
          (.catch (fn [e]
                    (is (nil? e) (str "promise rejected: " e))
                    (done)))))))

(defn- attach-throttling-wss
  "Connection-burst throttler: after `max-conns` upgrades, reject the rest
   with HTTP 429. Used to exercise the :info throttling branch of
   test-ws-connection-burst."
  [server max-conns]
  (let [wss (ws/WebSocketServer. #js {:noServer true})
        seen (atom 0)]
    (.on server "upgrade"
         (fn [req socket head]
           (let [n (swap! seen inc)]
             (if (> n max-conns)
               (do (.write socket "HTTP/1.1 429 Too Many Requests\r\n\r\n")
                   (.destroy socket))
               (.handleUpgrade wss req socket head
                               (fn [s] (.emit wss "connection" s req)))))))
    (.on wss "connection"
         (fn [s] (.on s "error" (fn [_] nil))))
    wss))

(defn- attach-msg-throttling-wss
  "Message-burst throttler: closes the socket with 1008 (policy) after
   `max-msgs` frames. Used to exercise the :info branch of
   test-ws-message-burst."
  [server max-msgs]
  (let [wss (ws/WebSocketServer. #js {:noServer true})]
    (.on server "upgrade"
         (fn [req socket head]
           (.handleUpgrade wss req socket head
                           (fn [s] (.emit wss "connection" s req)))))
    (.on wss "connection"
         (fn [s]
           (let [count-atom (atom 0)]
             (.on s "message"
                  (fn [_]
                    (when (> (swap! count-atom inc) max-msgs)
                      (try (.close s 1008 "rate limit") (catch :default _)))))
             (.on s "error" (fn [_] nil)))))
    wss))

(deftest connection-burst-no-limit-flags-medium
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg] (probe/test-ws-connection-burst! cfg)))
        (.then (fn [finding]
                 (testing "server with no connection cap raises :medium"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :medium (:severity finding)))
                     (is (re-find #"connection burst" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest connection-burst-throttled-emits-info
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-throttling-wss server 5))
         (fn [cfg] (probe/test-ws-connection-burst! cfg)))
        (.then (fn [finding]
                 (testing "server that rejects excess upgrades emits :info"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :info (:severity finding)))
                     (is (re-find #"throttling" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest message-burst-no-limit-flags-medium
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-good-wss server))
         (fn [cfg] (probe/test-ws-message-burst! cfg)))
        (.then (fn [finding]
                 (testing "server with no per-conn message cap raises :medium"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :medium (:severity finding)))
                     (is (re-find #"message rate not bounded" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(deftest message-burst-throttled-emits-info
  (async done
    (-> (run-with-server
         (fn [server _h] (attach-msg-throttling-wss server 10))
         (fn [cfg] (probe/test-ws-message-burst! cfg)))
        (.then (fn [finding]
                 (testing "server that closes after message burst emits :info"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :info (:severity finding)))
                     (is (re-find #"throttling" (:title finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (t/successful? m) 0 1)))

(run-tests 'shipshape.probes.websocket-test)
