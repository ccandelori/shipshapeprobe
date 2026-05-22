(ns shipshape.http-test
  (:require [clojure.test :as t :refer [deftest is testing async run-tests use-fixtures]]
            [promesa.core :as p]
            [shipshape.http :as http]))

(defn- fake-response
  "Builds a fetch-like Response object backed by a plain map. Supports
   :status, :url, :headers (a map), :set-cookies (vector of raw Set-Cookie
   strings), and :body (string)."
  [{:keys [status url headers set-cookies body]
    :or {status 200 headers {} set-cookies [] body ""}}]
  (let [hdrs (js/Headers. (clj->js headers))]
    (doseq [c set-cookies] (.append hdrs "set-cookie" c))
    #js {:status status
         :url url
         :headers hdrs
         :text (fn [] (p/resolved body))}))

(defn- fake-fetch [responses-atom]
  (fn [url opts]
    (swap! responses-atom update :calls (fnil conj []) {:url url :opts opts})
    (let [next-fn (first (:queue @responses-atom))]
      (swap! responses-atom update :queue rest)
      (p/resolved (next-fn url opts)))))

;; Each test installs its own fetch and we restore the default after.
(defn- with-fake-fetch [responses test-body]
  (let [state (atom {:queue responses :calls []})
        prev (http/set-fetch! (fake-fetch state))]
    (-> (p/do! (test-body state))
        (p/finally (fn [_ _] (http/set-fetch! prev))))))

(defn- fail-on-reject
  "Returns a handler suitable for `p/catch` that asserts a rejection-free
   chain and calls `done`. Without this, a rejected promise causes the
   `clojure.test` async block to hang instead of failing deterministically."
  [done]
  (fn [e]
    (is (nil? e) (str "async chain rejected: " e))
    (done)))

(deftest jar-roundtrip
  (testing "absorb-set-cookie! parses Set-Cookie and stores by host"
    (let [jar (http/new-jar)
          resp (fake-response {:url "http://localhost:3000/api/auth/login"
                               :set-cookies ["session_id=abc123; Max-Age=900; HttpOnly; Path=/"]})]
      (http/absorb-set-cookie! jar resp)
      (let [host-cookies (get @jar "localhost:3000")]
        (is (= "abc123" (get-in host-cookies ["session_id" :value])))
        (is (= "900" (get-in host-cookies ["session_id" :attrs :max-age])))
        (is (true? (get-in host-cookies ["session_id" :attrs :httponly]))))))

  (testing "jar->cookie-header emits stored cookies for matching host"
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["localhost:3000" "session_id"] {:value "abc123" :attrs {}})
      (is (= "session_id=abc123"
             (http/jar->cookie-header jar "http://localhost:3000/api/me")))
      (is (nil? (http/jar->cookie-header jar "http://other.example/x")))))

  (testing "jar->cookie-header concatenates multiple cookies"
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["x.test" "a"] {:value "1" :attrs {}})
      (swap! jar assoc-in ["x.test" "b"] {:value "2" :attrs {}})
      (let [hdr (http/jar->cookie-header jar "http://x.test/")]
        (is (re-find #"a=1" hdr))
        (is (re-find #"b=2" hdr))
        (is (re-find #"; " hdr))))))

(deftest request-shape
  (async done
    (with-fake-fetch
      [(fn [url _]
         (fake-response {:url url
                         :status 200
                         :headers {"content-type" "application/json"}
                         :body "{\"ok\":true}"}))]
      (fn [state]
        (-> (http/request {:method :get
                           :url "http://localhost:3000/api/health"
                           :headers {:accept "application/json"}
                           :timeout-ms 1000})
            (p/then (fn [resp]
                      (is (= 200 (:status resp)))
                      (is (= "{\"ok\":true}" (:body resp)))
                      (is (= "application/json" (get-in resp [:headers "content-type"])))
                      (is (nil? (:error resp)))
                      (is (number? (:duration-ms resp)))
                      (let [call (first (:calls @state))
                            opts (:opts call)
                            sent-headers (js->clj (.-headers opts))]
                        (is (= "GET" (.-method opts)))
                        (is (= "application/json" (get sent-headers "accept")))
                        (is (= "manual" (.-redirect opts))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest request-json-body-encoding
  (async done
    (with-fake-fetch
      [(fn [url _] (fake-response {:url url :status 201 :body "ok"}))]
      (fn [state]
        (-> (http/request {:method :post
                           :url "http://localhost:3000/api/auth/login"
                           :body {:email "a@b" :password "p"}
                           :timeout-ms 1000})
            (p/then (fn [resp]
                      (is (= 201 (:status resp)))
                      (let [call (first (:calls @state))
                            opts (:opts call)
                            sent-headers (js->clj (.-headers opts))]
                        (is (= "POST" (.-method opts)))
                        (is (= "application/json" (get sent-headers "content-type")))
                        (is (= "{\"email\":\"a@b\",\"password\":\"p\"}" (.-body opts))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest request-with-cookie-jar
  (async done
    (let [jar (http/new-jar)]
      (with-fake-fetch
        [(fn [url _]
           (fake-response
            {:url url
             :status 200
             :set-cookies ["session_id=tok-1; Max-Age=900; HttpOnly"]
             :body ""}))
         (fn [url _] (fake-response {:url url :status 200 :body "second"}))]
        (fn [state]
          (-> (http/request {:method :post
                             :url "http://api.test/api/auth/login"
                             :body {:email "a@b" :password "p"}
                             :cookie-jar jar
                             :timeout-ms 1000})
              (p/then (fn [_]
                        (is (= "tok-1" (get-in @jar ["api.test" "session_id" :value])))
                        (http/request {:method :get
                                       :url "http://api.test/api/me"
                                       :cookie-jar jar
                                       :timeout-ms 1000})))
              (p/then (fn [_resp]
                        (let [second-call (second (:calls @state))
                              sent (js->clj (.-headers (:opts second-call)))]
                          (is (= "session_id=tok-1" (get sent "cookie"))))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest request-network-error-captured
  (async done
    (let [boom (ex-info "ECONNREFUSED" {:code "ECONNREFUSED"})
          prev (http/set-fetch! (fn [_url _opts] (p/rejected boom)))]
      (-> (http/request {:method :get :url "http://nope.test/" :timeout-ms 500})
          (p/then (fn [resp]
                    (is (= 0 (:status resp)))
                    (is (some? (:error resp)))
                    (is (= "ECONNREFUSED" (.-message (:error resp))))))
          (p/finally (fn [_ _] (http/set-fetch! prev) (done)))))))

(deftest request-timeout-fires
  (async done
    (let [prev (http/set-fetch!
                (fn [_url _opts]
                  (js/Promise. (fn [_resolve _reject]))))]
      (-> (http/request {:method :get :url "http://slow.test/" :timeout-ms 25})
          (p/then (fn [resp]
                    (is (= 0 (:status resp)))
                    (is (some? (:error resp)))
                    (is (re-find #"timed out" (.-message (:error resp))))))
          (p/finally (fn [_ _] (http/set-fetch! prev) (done)))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (or (pos? (:fail m)) (pos? (:error m))) 1 0)))

(run-tests 'shipshape.http-test)
