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

(defn- run-with-server
  "Boots an http server, attaches (attach-fn server) to it, runs (f config),
   then tears down. Resolves to the result of (f config)."
  [attach-fn f]
  (let [healthy? (atom true)
        server (make-http-server healthy?)]
    (attach-fn server healthy?)
    (p/let [port (listen server)
            cfg {:target (str "http://127.0.0.1:" port)
                 :ws (str "ws://127.0.0.1:" port)
                 :session-cookie good-cookie}
            result (f cfg)
            _ (close-server server)]
      result)))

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
           (probe/test-unauth-connection (dissoc cfg :session-cookie))))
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
         (fn [cfg] (probe/test-oversized-frames cfg)))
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
         (fn [cfg] (probe/test-malformed-frames cfg)))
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
           (probe/test-malformed-frames (dissoc cfg :session-cookie))))
        (.then (fn [finding]
                 (testing "no session cookie produces :info skip finding"
                   (is (some? finding))
                   (when finding
                     (is (f/valid? finding))
                     (is (= :info (:severity finding)))))
                 (done)))
        (.catch (fn [e] (is (nil? e) (str "promise rejected: " e)) (done))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (t/successful? m) 0 1)))

(run-tests 'shipshape.probes.websocket-test)
