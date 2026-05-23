(ns shipshape.probes.auth-test
  (:require [clojure.string :as str]
            [clojure.test :as t :refer [deftest is testing async run-tests]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]
            [shipshape.probes.auth :as auth]))

(defn- fake-response
  [{:keys [status url headers set-cookies body]
    :or {status 200 headers {} set-cookies [] body ""}}]
  (let [hdrs (js/Headers. (clj->js headers))]
    (doseq [c set-cookies] (.append hdrs "set-cookie" c))
    #js {:status status
         :url url
         :headers hdrs
         :text (fn [] (p/resolved body))}))

(defn- scripted-fetch
  "Returns a fetch impl that responds based on path-suffix matches in `script`.
   Each entry in script is a function (req-map) -> response-map. The first
   matching entry wins. req-map is {:url :method :body :headers}. Falls back
   to a 404 if nothing matches."
  [script]
  (fn [url opts]
    (let [method (.-method opts)
          body (.-body opts)
          headers (js->clj (.-headers opts))
          req {:url url :method method :body body :headers headers}
          match (some (fn [{:keys [match respond]}]
                        (when (match req) respond))
                      script)
          resp-map (if match (match req) {:status 404 :url url :body ""})]
      (p/resolved (fake-response (assoc resp-map :url url))))))

(defn- with-script [script body-fn]
  (let [prev (http/set-fetch!
              (fn [url opts]
                (let [method (.-method opts)
                      headers (js->clj (.-headers opts))
                      cookie (get headers "cookie")
                      sent-body (.-body opts)
                      req {:url url :method method :cookie cookie :body sent-body}
                      hit (some (fn [{:keys [match respond]}]
                                  (when (match req) respond))
                                script)
                      resp-map (cond
                                 (fn? hit) (hit req)
                                 (some? hit) hit
                                 :else {:status 404 :body "not in script"})]
                  (p/resolved (fake-response (assoc resp-map :url url))))))]
    (-> (p/do! (body-fn))
        (p/finally (fn [_ _] (http/set-fetch! prev))))))

(defn- valid-findings? [findings]
  (and (sequential? findings)
       (every? f/valid? findings)))

(defn- fail-on-reject
  "Returns a handler suitable for `p/catch` that asserts a rejection-free
   chain and calls `done`. Without this, a rejected promise causes the
   `clojure.test` async block to hang instead of failing deterministically."
  [done]
  (fn [e]
    (is (nil? e) (str "async chain rejected: " e))
    (done)))

(deftest pure-helpers
  (testing "shannon-entropy"
    (is (= 0.0 (auth/shannon-entropy "")))
    (is (= 0.0 (auth/shannon-entropy "aaaaaa")))
    (is (< 3.9 (auth/shannon-entropy "0123456789abcdef0123456789abcdef") 4.1)))

  (testing "looks-jwt?"
    (is (auth/looks-jwt? "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"))
    (is (not (auth/looks-jwt? "abcdef")))
    (is (not (auth/looks-jwt? "one.two"))))

  (testing "decode-jwt accepts alg:none header"
    (let [;; {"alg":"none"}.{"sub":"1"}.""
          tok "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
          dec (auth/decode-jwt tok)]
      (is (= "none" (get-in dec [:header :alg])))
      (is (= "1" (get-in dec [:payload :sub])))))

  (testing "sequential-digits?"
    (is (auth/sequential-digits? "12345678"))
    (is (auth/sequential-digits? "987654"))
    (is (not (auth/sequential-digits? "12345670"))))

  (testing "parse-login-flag"
    (is (= {:email "u@x" :password "pw:with:colon"}
           (auth/parse-login-flag "u@x:pw:with:colon")))
    (is (nil? (auth/parse-login-flag nil)))
    (is (nil? (auth/parse-login-flag "")))
    (is (nil? (auth/parse-login-flag "no-colon"))))

  (testing "resolve-creds defaults to seeded dev user"
    (is (= "dev@ship.local" (:email (auth/resolve-creds {}))))
    (is (= "p" (:password (auth/resolve-creds {:login "u:p"})))))

  (testing "resolve-non-admin-creds defaults to seeded alice user"
    (is (= "alice.chen@ship.local" (:email (auth/resolve-non-admin-creds {}))))
    (is (= "non@x" (:email (auth/resolve-non-admin-creds {:non-admin-login "non@x:pw"}))))))

(deftest test-weak-tokens-flags-low-entropy
  (let [findings (auth/test-weak-tokens!
                  {:target "http://t" :token-value "aaaaaaaa"})]
    (is (valid-findings? findings))
    (is (pos? (count findings)))
    (let [hit (first (filter #(re-find #"128 bits" (:title %)) findings))]
      (is (some? hit))
      (is (= :auth (:category hit)))
      (is (= :high (:severity hit)))
      (is (seq (:repro hit))))))

(deftest test-weak-tokens-flags-jwt-none
  (let [tok "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
        findings (auth/test-weak-tokens! {:target "http://t" :token-value tok})
        hit (first (filter #(re-find #"alg" (:title %)) findings))]
    (is (valid-findings? findings))
    (is (some? hit))
    (is (= :critical (:severity hit)))))

(deftest test-weak-tokens-quiet-for-strong-token
  ;; 64 bytes of hex => 64 chars * 4 bits/char ≈ 256 bits entropy
  (let [tok "f47ac10b58cc4372a5670e02b2c3d479f47ac10b58cc4372a5670e02b2c3d479"
        findings (auth/test-weak-tokens! {:target "http://t" :token-value tok})]
    (is (valid-findings? findings))
    (is (empty? findings))))

(deftest test-token-expiry-missing-attrs
  (let [findings (auth/test-token-expiry!
                  {:target "http://t"
                   :token-cookie {:value "x" :attrs {}}
                   :token-value "x"})
        hit (first (filter #(re-find #"missing expiry" (:title %)) findings))]
    (is (valid-findings? findings))
    (is (some? hit))
    (is (= :medium (:severity hit)))))

(deftest test-token-expiry-too-long
  (let [findings (auth/test-token-expiry!
                  {:target "http://t"
                   :token-cookie {:value "x" :attrs {:max-age "604800"}}
                   :token-value "x"})
        hit (first (filter #(re-find #"24 hours" (:title %)) findings))]
    (is (valid-findings? findings))
    (is (some? hit))
    (is (= :medium (:severity hit)))))

(deftest test-token-expiry-quiet-when-bounded
  (let [findings (auth/test-token-expiry!
                  {:target "http://t"
                   :token-cookie {:value "x" :attrs {:max-age "900"}}
                   :token-value "x"})]
    (is (valid-findings? findings))
    (is (empty? findings))))

(deftest test-token-expiry-jwt-missing-exp
  (let [tok "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
        findings (auth/test-token-expiry!
                  {:target "http://t"
                   :token-cookie {:value tok :attrs {:max-age "900"}}
                   :token-value tok})
        hit (first (filter #(re-find #"exp claim" (:title %)) findings))]
    (is (valid-findings? findings))
    (is (some? hit))
    (is (= :high (:severity hit)))))

(deftest test-unauth-routes-emits-findings-for-2xx
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond (fn [r]
                   (if (str/includes? (:url r) "/api/admin/users")
                     {:status 401 :body "unauthorized"}
                     {:status 200 :body "leak!"}))}]
      (fn []
        (-> (auth/test-unauth-routes! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (every? #(= :auth (:category %)) findings))
                      (is (every? #(= :high (:severity %)) findings))
                      (is (every? #(seq (:repro %)) findings))
                      (is (not-any? #(str/includes? (:endpoint %) "/api/admin/users")
                                    findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-unauth-routes-quiet-when-401
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond (fn [_] {:status 401 :body "no"})}]
      (fn []
        (-> (auth/test-unauth-routes! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-privilege-escalation-idor
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        [{:match (fn [r] (str/includes? (:url r) "/api/documents/"))
          :respond {:status 200 :body "{\"id\":\"...\"}"}}
         {:match (fn [r] (str/includes? (:url r) "/api/admin/users"))
          :respond {:status 403 :body "forbidden"}}]
        (fn []
          (-> (auth/test-privilege-escalation! {:target "http://api.test" :non-admin-jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (let [idor (first (filter #(re-find #"IDOR" (:title %)) findings))]
                          (is (some? idor))
                          (is (= :high (:severity idor))))
                        (is (not-any? #(re-find #"Admin route" (:title %)) findings))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-privilege-escalation-admin
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        [{:match (fn [r] (str/includes? (:url r) "/api/documents/"))
          :respond {:status 404 :body "not found"}}
         {:match (fn [r] (str/includes? (:url r) "/api/admin/users"))
          :respond {:status 200 :body "[]"}}]
        (fn []
          (-> (auth/test-privilege-escalation! {:target "http://api.test" :non-admin-jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (let [adm (first (filter #(re-find #"Admin route" (:title %)) findings))]
                          (is (some? adm))
                          (is (= :critical (:severity adm))))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-privilege-escalation-skips-without-non-admin-jar
  (async done
    (-> (auth/test-privilege-escalation! {:target "http://api.test"})
        (p/then (fn [findings]
                  (is (valid-findings? findings))
                  (is (= 1 (count findings)))
                  (let [f (first findings)]
                    (is (= :info (:severity f)))
                    (is (= :auth (:category f)))
                    (is (re-find #"skipped" (:title f))))
                  (done)))
        (p/catch (fail-on-reject done)))))

(deftest run-probe-happy-path
  (async done
    (with-script
      [{:match (fn [r] (str/ends-with? (:url r) "/api/auth/login"))
        :respond {:status 200
                  :body "{\"success\":true}"
                  :set-cookies ["session_id=f47ac10b58cc4372a5670e02b2c3d479f47ac10b58cc4372a5670e02b2c3d479; Max-Age=900; HttpOnly; Path=/"]}}
       {:match (fn [_] true)
        :respond {:status 401 :body "no"}}]
      (fn []
        (-> (auth/run-probe {:target "http://api.test"
                             :login nil
                             :non-admin-session-jar (http/new-jar)})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      ;; All probe sub-tests should pass against a clean server.
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest run-probe-emits-info-on-login-failure
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 401 :body "bad creds"}}]
      (fn []
        (-> (auth/run-probe {:target "http://api.test" :login "bad@x:nope"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (= 1 (count findings)))
                      (let [f (first findings)]
                        (is (= :info (:severity f)))
                        (is (= :auth (:category f)))
                        (is (re-find #"bootstrap" (:title f))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest run-probe-vulnerable-server
  (async done
    (with-script
      [{:match (fn [r] (str/ends-with? (:url r) "/api/auth/login"))
        :respond {:status 200
                  :body "{\"success\":true}"
                  ;; Weak short low-entropy token + long lifetime.
                  :set-cookies ["session_id=abc; Max-Age=99999999; HttpOnly; Path=/"]}}
       {:match (fn [r] (str/includes? (:url r) "/api/documents/"))
        :respond {:status 200 :body "{\"id\":\"...\"}"}}
       {:match (fn [r] (str/includes? (:url r) "/api/admin/users"))
        :respond {:status 200 :body "[]"}}
       {:match (fn [_] true)
        :respond {:status 200 :body "leak"}}]
      (fn []
        (-> (auth/run-probe {:target "http://api.test"
                             :non-admin-session-jar (http/new-jar)})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (some #(re-find #"entropy" (:title %)) findings))
                      (is (some #(re-find #"24 hours" (:title %)) findings))
                      (is (some #(re-find #"IDOR" (:title %)) findings))
                      (is (some #(re-find #"Admin route" (:title %)) findings))
                      (is (some #(re-find #"Unauthenticated" (:title %)) findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (or (pos? (:fail m)) (pos? (:error m))) 1 0)))

(run-tests 'shipshape.probes.auth-test)
