(ns shipshape.probes.input-test
  (:require [clojure.string :as str]
            [clojure.test :as t :refer [deftest is testing async run-tests]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]
            [shipshape.probes.input :as input]))

;; ---------------------------------------------------------------------------
;; Fetch-mocking helpers, modelled on auth_test/with-script.

(defn- fake-response
  [{:keys [status url headers set-cookies body duration-ms]
    :or {status 200 headers {} set-cookies [] body ""}}]
  (let [hdrs (js/Headers. (clj->js headers))]
    (doseq [c set-cookies] (.append hdrs "set-cookie" c))
    (cond-> #js {:status status
                 :url url
                 :headers hdrs
                 :text (fn [] (p/resolved body))}
      duration-ms (doto (aset "__delay" duration-ms)))))

(defn- parse-body [raw]
  (try
    (when (and raw (seq raw))
      (-> raw js/JSON.parse (js->clj :keywordize-keys true)))
    (catch :default _ nil)))

(defn- with-script
  "Installs a scripted fetch impl. `script` is a sequence of
   {:match (req -> bool) :respond (req -> response-map) | response-map}.
   The first match wins; misses respond 404. Calls `body-fn`, restores the
   previous fetch when its returned promise settles, and returns the same
   promise."
  [script body-fn]
  (let [prev (http/set-fetch!
              (fn [url opts]
                (let [method (.-method opts)
                      headers (js->clj (.-headers opts))
                      cookie (get headers "cookie")
                      sent-body (.-body opts)
                      req {:url url
                           :method method
                           :cookie cookie
                           :body sent-body
                           :body-edn (parse-body sent-body)}
                      hit (some (fn [{:keys [match respond]}]
                                  (when (match req) respond))
                                script)
                      resp-map (cond
                                 (fn? hit) (hit req)
                                 (some? hit) hit
                                 :else {:status 404 :body "not in script"})
                      delay-ms (:delay-ms resp-map)
                      resp (fake-response (assoc resp-map :url url))]
                  (if delay-ms
                    (p/delay delay-ms resp)
                    (p/resolved resp)))))]
    (-> (p/do! (body-fn))
        (p/finally (fn [_ _] (http/set-fetch! prev))))))

(defn- valid-findings? [findings]
  (and (sequential? findings)
       (every? f/valid? findings)))

(defn- login-script
  "Script entries that satisfy `auth/login!`'s expectations (200 + session
   cookie). Tests prepend domain-specific scripts before this."
  []
  [{:match (fn [r] (str/ends-with? (:url r) "/api/auth/login"))
    :respond {:status 200
              :body "{\"success\":true}"
              :set-cookies ["session_id=" "session_id=f47ac10b58cc4372a5670e02b2c3d479f47ac10b58cc4372a5670e02b2c3d479; Max-Age=900; HttpOnly; Path=/"]}}])

(defn- login-script-real
  "Same as login-script but with a single valid Set-Cookie value."
  []
  [{:match (fn [r] (str/ends-with? (:url r) "/api/auth/login"))
    :respond {:status 200
              :body "{\"success\":true}"
              :set-cookies ["session_id=f47ac10b58cc4372a5670e02b2c3d479f47ac10b58cc4372a5670e02b2c3d479; Max-Age=900; HttpOnly; Path=/"]}}])

(defn- fail-on-reject
  "Returns a handler suitable for `p/catch` that asserts a rejection-free
   chain and calls `done`. Without this, a rejected promise causes the
   `clojure.test` async block to hang instead of failing deterministically."
  [done]
  (fn [e]
    (is (nil? e) (str "async chain rejected: " e))
    (done)))

;; ---------------------------------------------------------------------------
;; Pure helpers.

(deftest pure-helpers
  (testing "payload-reflected? detects un-encoded payloads"
    (is (input/payload-reflected? "hello <script>alert('x')</script> world"
                                  "<script>alert('x')</script>"))
    (is (not (input/payload-reflected?
              "hello &lt;script&gt;alert('x')&lt;/script&gt; world"
              "<script>alert('x')</script>")))
    (is (not (input/payload-reflected? "" "<script>"))))

  (testing "sql-error-detected? matches case-insensitively"
    (is (input/sql-error-detected? "PG: syntax error at or near \"FROM\""))
    (is (input/sql-error-detected? "Postgres exploded"))
    (is (not (input/sql-error-detected? "Internal server error"))))

  (testing "timing-anomaly? respects threshold"
    (is (input/timing-anomaly? 2500))
    (is (not (input/timing-anomaly? 500)))
    (is (not (input/timing-anomaly? nil))))

  (testing "build-string yields exact size"
    (is (= 1024 (count (input/build-string 1024)))))

  (testing "substitute-payload replaces placeholders in nested maps"
    (is (= {:a "X" :b {:c "X" :d 1}}
           (input/substitute-payload {:a "__PAYLOAD__"
                                      :b {:c "__PAYLOAD__" :d 1}}
                                     "X"))))

  (testing "field-path defaults to top-level when :field-paths is unset"
    (is (= [:title] (input/field-path {:fields [:title]} :title))))

  (testing "field-path returns nested path when configured"
    (is (= [:content :content 0 :content 0 :text]
           (input/field-path {:fields [:text]
                              :field-paths {:text [:content :content 0 :content 0 :text]}}
                             :text))))

  (testing "place-payload writes the placeholder at the resolved nested path"
    (let [endpoint {:body-template {:content {:type "doc"
                                              :content [{:type "paragraph"
                                                         :content [{:type "text" :text ""}]}]}}
                    :fields [:text]
                    :field-paths {:text [:content :content 0 :content 0 :text]}}
          placed (input/place-payload endpoint :text)]
      (is (= "__PAYLOAD__"
             (get-in placed [:content :content 0 :content 0 :text])))
      (is (= "X" (get-in (input/substitute-payload placed "X")
                         [:content :content 0 :content 0 :text])))))

  (testing "build-query-url and build-path-url URL-encode payloads"
    (let [u1 (input/build-query-url "http://t/x" :q "<script>")]
      (is (re-find #"q=%3Cscript%3E" u1))
      (is (not (re-find #"<script>" u1))))
    ;; encodeURIComponent does not encode single quotes; that's accepted.
    (let [u2 (input/build-path-url "http://t/x/" "' OR 1=1--")]
      (is (re-find #"%20OR%201%3D1--" u2))
      (is (not (re-find #" OR " u2)))))

  (testing "stack-trace-present? recognises common signatures"
    (is (input/stack-trace-present? "Error: bad\n    at handler (/app/x.ts:12:3)"))
    (is (not (input/stack-trace-present? "ok"))))

  (testing "server-error? identifies 5xx"
    (is (input/server-error? 500))
    (is (input/server-error? 599))
    (is (not (input/server-error? 200)))
    (is (not (input/server-error? 400)))))

;; ---------------------------------------------------------------------------
;; Stored XSS.

(deftest test-xss-stored-flags-unencoded-reflection
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        [{:match (fn [r] (and (= (:method r) "POST")
                              (str/ends-with? (:url r) "/api/documents")))
          :respond (fn [_] {:status 201 :body "{\"id\":\"doc-1\"}"})}
         ;; Readback echoes whatever title was last posted via JSON-encoded body
         ;; substring extraction. Since each request is a fresh closure, the
         ;; payload reflects via the request body captured by the closure below.
         {:match (fn [r] (and (= (:method r) "GET")
                              (str/includes? (:url r) "/api/documents/doc-1")))
          :respond (fn [_]
                     ;; Echo every XSS payload at once to ensure each per-payload
                     ;; request observes a verbatim reflection.
                     {:status 200
                      :body (str "{\"id\":\"doc-1\",\"title\":\""
                                 (str/join "|" input/xss-payloads) "\"}")})}
         ;; Issues endpoint: read-back returns escaped content, so no finding.
         {:match (fn [r] (and (= (:method r) "POST")
                              (str/ends-with? (:url r) "/api/issues")))
          :respond (fn [_] {:status 201 :body "{\"id\":\"iss-1\"}"})}
         {:match (fn [r] (and (= (:method r) "GET")
                              (str/includes? (:url r) "/api/issues/iss-1")))
          :respond (fn [_] {:status 200
                            :body "{\"id\":\"iss-1\",\"title\":\"&lt;script&gt;\"}"})}]
        (fn []
          (-> (input/test-xss-stored! {:target "http://api.test" :jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (is (pos? (count findings)))
                        (let [doc-hits (filter
                                        #(= "/api/documents" (:endpoint %))
                                        findings)
                              iss-hits (filter
                                        #(= "/api/issues" (:endpoint %))
                                        findings)]
                          (is (= (* 7 (count input/xss-payloads)) (count doc-hits))
                              "one finding per XSS payload per CREATE-on-/api/documents entry (6 title variants + 1 TipTap content)")
                          (is (empty? iss-hits)
                              "escaped read-back must not produce a finding")
                          (is (every? #(= :high (:severity %)) doc-hits))
                          (is (every? #(= :input (:category %)) doc-hits))
                          (is (some (fn [f] (= (first input/xss-payloads)
                                               (get-in f [:evidence :payload])))
                                    doc-hits))
                          (is (every? #(seq (:repro %)) doc-hits)))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-xss-stored-quiet-when-no-jar
  (async done
    (-> (input/test-xss-stored! {:target "http://api.test" :jar nil})
        (p/then (fn [findings]
                  (is (= [] findings))
                  (done)))
        (p/catch (fail-on-reject done)))))

;; ---------------------------------------------------------------------------
;; Reflected XSS.

(deftest test-xss-reflected-flags-unencoded
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        ;; /api/search/mentions echoes ?q= verbatim.
        [{:match (fn [r] (str/includes? (:url r) "/api/search/mentions"))
          :respond (fn [r] {:status 200
                            :body (str "{\"echo\":\""
                                       (-> r :url
                                           (str/split #"q=") last
                                           (js/decodeURIComponent))
                                       "\"}")})}
         {:match (fn [_] true)
          :respond {:status 200 :body "ok"}}]
        (fn []
          (-> (input/test-xss-reflected! {:target "http://api.test" :jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (let [mentions (filter
                                        #(= "/api/search/mentions" (:endpoint %))
                                        findings)]
                          (is (= (count input/xss-payloads) (count mentions)))
                          (is (every? #(= :medium (:severity %)) mentions))
                          (is (every? #(seq (:repro %)) mentions))
                          (is (every? #(= :input (:category %)) mentions)))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-xss-reflected-quiet-on-escaped-server
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 200 :body "[]"}}]
      (fn []
        (-> (input/test-xss-reflected! {:target "http://api.test" :jar nil})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

;; ---------------------------------------------------------------------------
;; SQL injection.

(deftest test-sqli-flags-error-leak
  (async done
    (with-script
      [{:match (fn [r] (str/includes? (:url r) "/api/search/mentions"))
        :respond (fn [_] {:status 500
                          :body "{\"error\":\"syntax error at or near \\\"FROM\\\"\"}"})}
       {:match (fn [_] true)
        :respond {:status 200 :body "ok"}}]
      (fn []
        (-> (input/test-sqli! {:target "http://api.test" :jar nil})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (let [hits (filter
                                  #(and (re-find #"error-based" (:title %))
                                        (= "/api/search/mentions" (:endpoint %)))
                                  findings)]
                        (is (pos? (count hits)))
                        (is (every? #(= :high (:severity %)) hits))
                        (is (every? #(= :input (:category %)) hits)))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-sqli-flags-timing
  (async done
    (with-script
      [{:match (fn [r] (and (str/includes? (:url r) "/api/search/mentions")
                            (str/includes? (:url r) "pg_sleep")))
        :respond {:status 200 :body "ok" :delay-ms 2200}}
       {:match (fn [_] true)
        :respond {:status 200 :body "ok"}}]
      (fn []
        (-> (input/test-sqli! {:target "http://api.test" :jar nil})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (let [hits (filter
                                  #(re-find #"timing-based" (:title %))
                                  findings)]
                        (is (pos? (count hits))
                            "timing anomaly must surface as a finding")
                        (is (every? #(= :high (:severity %)) hits)))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-sqli-flags-boolean-divergence
  (async done
    (with-script
      [{:match (fn [r] (and (str/includes? (:url r) "/api/search/mentions")
                            (str/includes? (:url r) "1%3D1")))
        :respond {:status 200 :body "[{\"id\":\"a\"},{\"id\":\"b\"},{\"id\":\"c\"},{\"id\":\"d\"}]"}}
       {:match (fn [r] (and (str/includes? (:url r) "/api/search/mentions")
                            (str/includes? (:url r) "1%3D2")))
        :respond {:status 200 :body "[]"}}
       {:match (fn [_] true)
        :respond {:status 200 :body "ok"}}]
      (fn []
        (-> (input/test-sqli! {:target "http://api.test" :jar nil})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (let [hits (filter
                                  #(re-find #"boolean-based" (:title %))
                                  findings)]
                        (is (pos? (count hits))
                            "boolean divergence must surface as a finding")
                        (is (every? #(= :high (:severity %)) hits)))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-sqli-quiet-on-safe-server
  (async done
    (with-script
      ;; All requests return the same generic 401.
      [{:match (fn [_] true)
        :respond {:status 401 :body "{\"error\":\"unauthorised\"}"}}]
      (fn []
        (-> (input/test-sqli! {:target "http://api.test" :jar nil})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

;; ---------------------------------------------------------------------------
;; Length validation.

(deftest test-length-flags-server-500
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        [{:match (fn [r] (and (= (:method r) "POST")
                              (str/ends-with? (:url r) "/api/documents")))
          :respond (fn [_] {:status 500
                            :body "Error: payload exploded\n    at handler (/app/x.ts:12:3)"})}
         {:match (fn [_] true)
          :respond {:status 400 :body "bad"}}]
        (fn []
          (-> (input/test-length! {:target "http://api.test" :jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (let [hits (filter
                                    #(re-find #"Server 500" (:title %))
                                    findings)]
                          (is (pos? (count hits)))
                          (is (every? #(= :medium (:severity %)) hits))
                          (is (every? #(true? (get-in % [:evidence :stack-trace-leaked?]))
                                      hits)))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-length-flags-1mb-accepted
  (async done
    (let [jar (http/new-jar)]
      (swap! jar assoc-in ["api.test" "session_id"] {:value "tok" :attrs {}})
      (with-script
        ;; Documents endpoint accepts everything with 201; issues rejects all.
        [{:match (fn [r] (and (= (:method r) "POST")
                              (str/ends-with? (:url r) "/api/documents")))
          :respond (fn [_] {:status 201 :body "{\"id\":\"d1\"}"})}
         {:match (fn [r] (and (= (:method r) "POST")
                              (str/ends-with? (:url r) "/api/issues")))
          :respond (fn [_] {:status 400 :body "{\"error\":\"too long\"}"})}]
        (fn []
          (-> (input/test-length! {:target "http://api.test" :jar jar})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (let [doc-hits (filter
                                        #(= "/api/documents" (:endpoint %))
                                        findings)
                              iss-hits (filter
                                        #(= "/api/issues" (:endpoint %))
                                        findings)]
                          (is (= 7 (count doc-hits))
                              "7 CREATE-on-/api/documents variants (6 title + 1 TipTap content) each fire the 1MB 'accepted' finding")
                          (is (every? #(= :low (:severity %)) doc-hits))
                          (is (every? #(= 1048576 (get-in % [:evidence :size]))
                                      doc-hits))
                          (is (empty? iss-hits)
                              "400 rejection must not fire any finding"))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-length-quiet-when-no-jar
  (async done
    (-> (input/test-length! {:target "http://api.test" :jar nil})
        (p/then (fn [findings]
                  (is (= [] findings))
                  (done)))
        (p/catch (fail-on-reject done)))))

;; ---------------------------------------------------------------------------
;; Orchestration.

(deftest run-probe-emits-info-on-login-failure
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 401 :body "bad creds"}}]
      (fn []
        (-> (input/run-probe {:target "http://api.test" :login "bad@x:nope"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (let [bootstrap (first
                                       (filter #(re-find #"bootstrap" (:title %))
                                               findings))]
                        (is (some? bootstrap))
                        (is (= :info (:severity bootstrap)))
                        (is (= :input (:category bootstrap))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest run-probe-clean-server-empty
  (async done
    (with-script
      (concat
       (login-script-real)
       ;; Clean server: rejects oversize POST/PATCH bodies, returns escaped JSON,
       ;; no SQL errors. The size check MUST cover PATCH too, otherwise UPDATE
       ;; flows would hit the readback match below and the 1MB body would look
       ;; "accepted" to the length probe.
       [{:match (fn [r] (and (contains? #{"POST" "PATCH"} (:method r))
                             (str/includes? (:url r) "/api/")))
         :respond (fn [r]
                    (let [size (count (or (:body r) ""))]
                      (if (> size 5000)
                        {:status 400 :body "{\"error\":\"too long\"}"}
                        {:status 201 :body "{\"id\":\"d-clean\"}"})))}
        {:match (fn [r] (str/includes? (:url r) "/api/documents/d-clean"))
         :respond {:status 200 :body "{\"id\":\"d-clean\",\"title\":\"safe\"}"}}
        {:match (fn [_] true)
         :respond {:status 200 :body "[]"}}])
      (fn []
        (-> (input/run-probe {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings)
                          "clean server: no bootstrap finding, no XSS/SQLi/length findings")
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest run-probe-vulnerable-server-aggregates-findings
  (async done
    (with-script
      (concat
       (login-script-real)
       ;; Stored: POST then GET reflects payload verbatim.
       [{:match (fn [r] (and (= (:method r) "POST")
                             (str/ends-with? (:url r) "/api/documents")))
         :respond (fn [_] {:status 201 :body "{\"id\":\"d-xss\"}"})}
        {:match (fn [r] (and (= (:method r) "GET")
                             (str/includes? (:url r) "/api/documents/d-xss")))
         :respond (fn [_] {:status 200
                           :body (str "<x>" (first input/xss-payloads) "</x>")})}
        ;; Issues accepted but escaped: no stored finding from this endpoint.
        {:match (fn [r] (and (= (:method r) "POST")
                             (str/ends-with? (:url r) "/api/issues")))
         :respond (fn [_] {:status 201 :body "{\"id\":\"i-1\"}"})}
        {:match (fn [r] (and (= (:method r) "GET")
                             (str/includes? (:url r) "/api/issues/i-1")))
         :respond (fn [_] {:status 200 :body "{\"id\":\"i-1\",\"title\":\"&lt;script&gt;\"}"})}
        ;; Reflected: /api/search/mentions echoes raw q.
        {:match (fn [r] (str/includes? (:url r) "/api/search/mentions"))
         :respond (fn [r]
                    (let [q (-> r :url (str/split #"q=") last
                                (js/decodeURIComponent))]
                      {:status 200
                       :body (str "{\"echo\":\"" q "\"}")}))}
        {:match (fn [_] true)
         :respond {:status 200 :body "ok"}}])
      (fn []
        (-> (input/run-probe {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (some #(re-find #"Stored XSS" (:title %)) findings))
                      (is (some #(re-find #"Reflected XSS" (:title %)) findings))
                      (is (every? #(= :input (:category %)) findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (or (pos? (:fail m)) (pos? (:error m))) 1 0)))

(run-tests 'shipshape.probes.input-test)
