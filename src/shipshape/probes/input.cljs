(ns shipshape.probes.input
  "Input-sanitization probe: XSS (stored + reflected), SQL injection, and
   length-validation tests against Ship's HTTP API. Endpoints are hard-coded
   from a read of `api/src/routes/` (commit cd2a401)."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]
            [shipshape.probes.auth :as auth]))

;; ---------------------------------------------------------------------------
;; Endpoint catalogue.
;;
;; Each writable entry documents the fields probed and the fields skipped (with
;; a reason). Read-only entries are query-parameter reflection surfaces.
;; Skipped fields here means "probed structurally elsewhere or not user-facing".

;; ---------------------------------------------------------------------------
;; Writable endpoints.
;;
;; Each entry is one (method,path,kind) tuple. CREATE entries POST a body
;; with the payload substituted into :fields. UPDATE entries first POST a
;; clean :seed body to obtain an id, then send the payload-laden body via
;; the entry's verb (PATCH) to the seeded :path-template, then GET the
;; readback. The coverage table below the probe explains the matrix.

(def ^:private tiptap-text-template
  "Minimal TipTap document with a single text node. The text leaf is the
   payload substitution point at path [:content :content 0 :content 0 :text]."
  {:type "doc"
   :content [{:type "paragraph"
              :content [{:type "text" :text ""}]}]})

(def ^:private tiptap-text-path
  "Path within a body-template that contains a top-level :content TipTap doc,
   pointing at the visible text leaf."
  [:content :content 0 :content 0 :text])

(def writable-endpoints
  "Endpoints that accept user-controlled write payloads. Used for stored-XSS
   and length probes. :fields are tested verbatim; :field-paths gives the
   `assoc-in` path within :body-template for fields nested deeper than the
   top level (defaults to [field] when omitted). :skipped documents
   user-facing surfaces that are intentionally not probed."
  [;; ------ CREATE paths: 6 document_type variants on POST /api/documents ----
   ;; Each variant exercises the same createDocumentSchema but lands the row
   ;; in a different document_type bucket, which downstream extraction logic
   ;; (sprint hypothesis, project goals, etc.) keys off. The TipTap content
   ;; surface is probed by a dedicated wiki entry below + the /content PATCH;
   ;; the property-backed convenience fields (hypothesis/plan/
   ;; design_review_notes/rejection_reason) get their own PATCH entries.
   {:label "POST /api/documents (wiki, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "wiki"
    :body-template {:document_type "wiki" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:document_type "enum-validated by Zod (createDocumentSchema)"
              :properties "JSONB free-form; structurally opaque to a single-string probe"}
    :readback {:method :get :path "/api/documents/"}}
   {:label "POST /api/documents (issue, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "issue"
    :body-template {:document_type "issue" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "issue-specific JSONB (state/priority/estimate); opaque to single-string probe"}
    :readback {:method :get :path "/api/documents/"}}
   {:label "POST /api/documents (program, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "program"
    :body-template {:document_type "program" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "RACI ids (accountable_id/consulted_ids/informed_ids) are UUIDs, not strings"}
    :readback {:method :get :path "/api/documents/"}}
   {:label "POST /api/documents (project, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "project"
    :body-template {:document_type "project" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "ICE scoring (impact/confidence/ease) are bounded ints"}
    :readback {:method :get :path "/api/documents/"}}
   {:label "POST /api/documents (sprint, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "sprint"
    :body-template {:document_type "sprint" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}
   {:label "POST /api/documents (person, title)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "person"
    :body-template {:document_type "person" :title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "person attributes live in JSONB; opaque to single-string probe"}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ CREATE: TipTap content body on POST /api/documents (wiki) -------
   ;; createDocumentSchema accepts `content: z.any().optional()` (the PATCH
   ;; /content endpoint validates a strict TipTap shape, but CREATE is
   ;; lenient). We embed the payload in a single text node and check the
   ;; readback for un-encoded reflection.
   {:label "POST /api/documents (wiki, TipTap content text)"
    :kind :create
    :method :post
    :path "/api/documents"
    :document-type "wiki"
    :body-template {:document_type "wiki"
                    :title "shipshapesec-content-seed"
                    :content tiptap-text-template}
    :fields [:text]
    :field-paths {:text tiptap-text-path}
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ CREATE: legacy /api/issues path (Ship has both surfaces) --------
   {:label "POST /api/issues (title)"
    :kind :create
    :method :post
    :path "/api/issues"
    :body-template {:title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "JSONB free-form, opaque"
              :description "stored in TipTap content via /content endpoint; covered there"}
    :readback {:method :get :path "/api/issues/"}}

   ;; ------ UPDATE paths: PATCH on a freshly-seeded doc --------------------
   ;; updateDocumentSchema differs from createDocumentSchema (looser type
   ;; enum, accepts convenience fields hypothesis/plan/design_review_notes/
   ;; rejection_reason that the server folds into properties). Each
   ;; user-facing string surface gets its own PATCH entry below.
   {:label "PATCH /api/documents/:id (wiki, title)"
    :kind :update
    :method :patch
    :path "/api/documents/:id"
    :path-template "/api/documents/__ID__"
    :document-type "wiki"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "wiki" :title "shipshapesec-seed"}}
    :body-template {:title "__PAYLOAD__"}
    :fields [:title]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ UPDATE: dedicated TipTap content endpoint ---------------------
   ;; PATCH /api/documents/:id/content validates strict TipTap shape. Seed
   ;; a wiki, then PATCH content with a payload-bearing text node. Read-back
   ;; goes through the same GET that all docs share.
   {:label "PATCH /api/documents/:id/content (TipTap text)"
    :kind :update
    :method :patch
    :path "/api/documents/:id/content"
    :path-template "/api/documents/__ID__/content"
    :document-type "wiki"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "wiki" :title "shipshapesec-seed-content"}}
    :body-template {:content tiptap-text-template}
    :fields [:text]
    :field-paths {:text tiptap-text-path}
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ UPDATE: sprint convenience fields (hypothesis, plan) ----------
   ;; updateDocumentSchema accepts both at the top level; server stores both
   ;; under properties.plan and returns them flattened on GET.
   {:label "PATCH /api/documents/:id (sprint, hypothesis)"
    :kind :update
    :method :patch
    :path "/api/documents/:id"
    :path-template "/api/documents/__ID__"
    :document-type "sprint"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "sprint" :title "shipshapesec-seed-sprint-hyp"}}
    :body-template {:hypothesis ""}
    :fields [:hypothesis]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}
   {:label "PATCH /api/documents/:id (sprint, plan)"
    :kind :update
    :method :patch
    :path "/api/documents/:id"
    :path-template "/api/documents/__ID__"
    :document-type "sprint"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "sprint" :title "shipshapesec-seed-sprint-plan"}}
    :body-template {:plan ""}
    :fields [:plan]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ UPDATE: project design_review_notes (Zod capped at 2000 chars)
   ;; Zod max-length means 1MB-class length probes will be rejected, which
   ;; is the right answer; the XSS probe still exercises encoding on read.
   {:label "PATCH /api/documents/:id (project, design_review_notes)"
    :kind :update
    :method :patch
    :path "/api/documents/:id"
    :path-template "/api/documents/__ID__"
    :document-type "project"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "project" :title "shipshapesec-seed-project-drn"}}
    :body-template {:design_review_notes ""}
    :fields [:design_review_notes]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   ;; ------ UPDATE: issue rejection_reason (Zod capped at 1000 chars) -----
   {:label "PATCH /api/documents/:id (issue, rejection_reason)"
    :kind :update
    :method :patch
    :path "/api/documents/:id"
    :path-template "/api/documents/__ID__"
    :document-type "issue"
    :seed {:method :post
           :path "/api/documents"
           :body {:document_type "issue" :title "shipshapesec-seed-issue-rej"}}
    :body-template {:rejection_reason ""}
    :fields [:rejection_reason]
    :skipped {}
    :readback {:method :get :path "/api/documents/"}}

   {:label "PATCH /api/issues/:id (title)"
    :kind :update
    :method :patch
    :path "/api/issues/:id"
    :path-template "/api/issues/__ID__"
    :seed {:method :post
           :path "/api/issues"
           :body {:title "shipshapesec-seed"}}
    :body-template {:title "__PAYLOAD__"}
    :fields [:title]
    :skipped {:properties "JSONB free-form; opaque"}
    :readback {:method :get :path "/api/issues/"}}])

(def reflected-endpoints
  "GET endpoints whose query parameters or path segments are echoed in the
   response body or in error messages. Used for reflected-XSS and SQLi."
  [{:path "/api/search/mentions"
    :method :get
    :param :q
    :style :query
    :description "search query, ILIKE-escaped server-side"}
   {:path "/api/documents"
    :method :get
    :param :type
    :style :query
    :description "document_type filter"}
   {:path "/api/documents/"
    :method :get
    :param :id
    :style :path
    :description "document UUID; path-injection candidate for SQLi"}
   {:path "/api/issues/by-ticket/"
    :method :get
    :param :number
    :style :path
    :description "ticket number; numeric path-injection candidate"}])

;; ---------------------------------------------------------------------------
;; Payload sets.

(def xss-payloads
  ["<script>alert('x')</script>"
   "<img src=x onerror=alert(1)>"
   "javascript:alert(1)"
   "<svg/onload=alert(1)>"
   "<iframe src=\"javascript:alert(1)\">"])

(def sqli-payloads
  ["' OR 1=1--"
   "' UNION SELECT NULL--"
   "' OR pg_sleep(2)--"
   "'||pg_sleep(2)||'"])

(def sqli-boolean-pair
  "Comparable payloads used to detect content-based blind SQLi: same length,
   only the truth value of the predicate differs."
  {:truthy "' OR 1=1--"
   :falsy "' OR 1=2--"})

(def sqli-error-patterns
  "Substrings (case-insensitive) that indicate a leaked database error
   surfaced to the response body."
  ["syntax error at or near"
   "duplicate key value"
   "unterminated quoted string"
   "invalid input syntax"
   "operator does not exist"
   "column reference"
   "pg_sleep"
   "psycopg"
   "pq:"
   "unhandled rejection"
   "queryfailederror"
   "postgres"])

(def length-sizes
  "Progression of payload sizes for the length probe, in bytes."
  [10240 102400 1048576])

(def ^:private sql-timing-threshold-ms 1800)
(def ^:private length-1mb 1048576)
(def ^:private body-excerpt-chars 200)
(def ^:private request-timeout-ms 10000)
(def ^:private sql-timing-timeout-ms 8000)

;; ---------------------------------------------------------------------------
;; Pure helpers.

(defn- truncate
  "Truncates `s` to `n` chars, suffixing with an ellipsis."
  [s n]
  (if (and s (> (count s) n))
    (str (subs s 0 n) "...")
    (or s "")))

(defn- lower [s]
  (when s (str/lower-case s)))

(defn payload-reflected?
  "True when `payload` appears verbatim (un-encoded) in `body`. HTML-encoded
   reflections such as `&lt;script&gt;` do not match the raw payload, so the
   function naturally distinguishes safe escaping from raw reflection."
  [body payload]
  (and (string? body)
       (string? payload)
       (str/includes? body payload)))

(defn sql-error-detected?
  "True when `body` contains any of the known SQL-error fingerprints
   (case-insensitive)."
  [body]
  (when-let [lb (lower body)]
    (boolean (some #(str/includes? lb %) sqli-error-patterns))))

(defn timing-anomaly?
  "True when the request elapsed longer than `sql-timing-threshold-ms`."
  [duration-ms]
  (and (number? duration-ms) (> duration-ms sql-timing-threshold-ms)))

(defn- string-of-length [n ch]
  (let [buf (js/Array. n)]
    (dotimes [i n] (aset buf i ch))
    (.join buf "")))

(defn build-string
  "Builds a string of size `n` bytes using the ASCII letter `A`."
  [n]
  (string-of-length n "A"))

(defn- url-encode [s]
  (js/encodeURIComponent s))

(defn build-query-url
  "Appends `?param=encoded(value)` to `base`."
  [base param value]
  (str base "?" (name param) "=" (url-encode value)))

(defn build-path-url
  "Appends an encoded path segment to `base`."
  [base value]
  (str base (url-encode value)))

(defn substitute-payload
  "Walks a body template replacing every `\"__PAYLOAD__\"` leaf with
   `payload`. Pure: never mutates the template."
  [template payload]
  (cond
    (= "__PAYLOAD__" template) payload
    (map? template) (into {} (map (fn [[k v]] [k (substitute-payload v payload)])) template)
    (vector? template) (mapv #(substitute-payload % payload) template)
    :else template))

(defn field-path
  "Resolves the `assoc-in` path for `field` within `endpoint`'s body-template.
   Defaults to `[field]` (top-level) when `:field-paths` does not list it."
  [endpoint field]
  (get-in endpoint [:field-paths field] [field]))

(defn place-payload
  "Returns `(:body-template endpoint)` with the placeholder `\"__PAYLOAD__\"`
   inserted at the resolved field path. Subsequent `substitute-payload`
   passes will replace the placeholder with the actual payload value. Kept
   as a named helper because both the stored-XSS and length probes need it."
  [endpoint field]
  (assoc-in (:body-template endpoint) (field-path endpoint field) "__PAYLOAD__"))

(defn body-excerpt
  "Returns an excerpt of `body` for evidence, capped at `body-excerpt-chars`."
  [body]
  (truncate body body-excerpt-chars))

(defn stack-trace-present?
  "Heuristic for an unredacted server stack trace in the response body."
  [body]
  (when-let [lb (lower body)]
    (boolean
     (or (str/includes? lb "    at ")
         (str/includes? lb "stack trace")
         (str/includes? lb "error: ")))))

(defn server-error?
  "5xx response, excluding 502/503 which are normal upstream-proxy signals."
  [status]
  (and (number? status)
       (>= status 500)
       (<= status 599)
       (not= status 502)
       (not= status 503)))

;; ---------------------------------------------------------------------------
;; Stored XSS (POST a writable endpoint, then read it back).

(defn- parse-id-from-body [s]
  (try
    (some-> (js/JSON.parse (or s "null")) .-id)
    (catch :default _ nil)))

(defn- post-and-readback!
  "CREATE flow: POST `body` to the endpoint, capture id, GET readback.
   Returns {:create resp :read resp :created-id id}."
  [target jar endpoint body]
  (p/let [create (http/request {:method (:method endpoint)
                                :url (str target (:path endpoint))
                                :cookie-jar jar
                                :body body
                                :timeout-ms request-timeout-ms})
          created-id (parse-id-from-body (:body create))
          read (when (and created-id (:readback endpoint))
                 (http/request {:method (-> endpoint :readback :method)
                                :url (str target (-> endpoint :readback :path) created-id)
                                :cookie-jar jar
                                :timeout-ms request-timeout-ms}))]
    {:create create :read read :created-id created-id}))

(defn- seed-patch-readback!
  "UPDATE flow: POST a clean :seed body to mint an id, send `body` via the
   endpoint's verb against the seeded id, then GET the readback. The :create
   slot in the returned map points to the PATCH response so downstream
   length-finding helpers (which inspect :create status) still work."
  [target jar endpoint body]
  (let [seed-cfg (:seed endpoint)]
    (p/let [seed-resp (http/request {:method (:method seed-cfg)
                                     :url (str target (:path seed-cfg))
                                     :cookie-jar jar
                                     :body (:body seed-cfg)
                                     :timeout-ms request-timeout-ms})
            seeded-id (parse-id-from-body (:body seed-resp))
            update-resp (when seeded-id
                          (http/request
                           {:method (:method endpoint)
                            :url (str target
                                      (str/replace (:path-template endpoint)
                                                   "__ID__" seeded-id))
                            :cookie-jar jar
                            :body body
                            :timeout-ms request-timeout-ms}))
            read (when (and seeded-id (:readback endpoint))
                   (http/request {:method (-> endpoint :readback :method)
                                  :url (str target (-> endpoint :readback :path) seeded-id)
                                  :cookie-jar jar
                                  :timeout-ms request-timeout-ms}))]
      {:create update-resp :read read :created-id seeded-id :seed seed-resp})))

(defn- exercise-write!
  "Dispatches on (:kind endpoint). CREATE entries hit `post-and-readback!`,
   UPDATE entries hit `seed-patch-readback!`. The returned shape is uniform
   so the finding builders below don't care which flavour ran."
  [target jar endpoint body]
  (case (:kind endpoint)
    :update (seed-patch-readback! target jar endpoint body)
    (post-and-readback! target jar endpoint body)))

(defn- stored-xss-finding [endpoint field payload result]
  (f/make-finding
   {:category :input
    :endpoint (:path endpoint)
    :title (str "Stored XSS reflected un-encoded in " (:path endpoint)
                " (" (name field) ")")
    :severity :high
    :description (str "Payload " (pr-str payload) " was posted to "
                      (:path endpoint) " in the " (name field) " field and "
                      "subsequently returned verbatim in the GET response, "
                      "indicating no server-side HTML escaping on read.")
    :repro [(str "POST " (:path endpoint) " with {\"" (name field) "\":" (pr-str payload) ", ...}")
            (str "GET " (-> endpoint :readback :path) "<created-id>")
            "Observe payload reflected without HTML entity encoding"]
    :recommendation "Encode user-controlled strings on output (e.g., escape HTML in rendered fields) or sanitise stored input with a vetted library."
    :evidence {:payload payload
               :field field
               :created-id (:created-id result)
               :create-status (-> result :create :status)
               :read-status (-> result :read :status)
               :body-excerpt (body-excerpt (-> result :read :body))}}))

(defn- run-stored-for-endpoint
  [target jar endpoint]
  (p/let [results (p/all
                   (for [field (:fields endpoint)
                         payload xss-payloads]
                     (p/let [body (substitute-payload
                                   (place-payload endpoint field)
                                   payload)
                             outcome (exercise-write! target jar endpoint body)]
                       {:field field :payload payload :outcome outcome})))]
    (->> results
         (filter (fn [{:keys [outcome payload]}]
                   (payload-reflected? (some-> outcome :read :body) payload)))
         (mapv (fn [{:keys [field payload outcome]}]
                 (stored-xss-finding endpoint field payload outcome))))))

(defn test-xss-stored!
  "Runs the stored-XSS probe across every writable endpoint. Returns a
   promise of a finding-vector. Requires an authenticated jar."
  [{:keys [target jar]}]
  (if-not jar
    (p/resolved [])
    (p/let [per-endpoint (p/all
                          (for [endpoint writable-endpoints]
                            (run-stored-for-endpoint target jar endpoint)))]
      (vec (apply concat per-endpoint)))))

;; ---------------------------------------------------------------------------
;; Reflected XSS (inject payload, check immediate response).

(defn- reflected-url [target endpoint payload]
  (case (:style endpoint)
    :query (build-query-url (str target (:path endpoint)) (:param endpoint) payload)
    :path (build-path-url (str target (:path endpoint)) payload)))

(defn- reflected-xss-finding [endpoint payload resp]
  (f/make-finding
   {:category :input
    :endpoint (:path endpoint)
    :title (str "Reflected XSS in " (:path endpoint)
                " via " (name (:param endpoint)))
    :severity :medium
    :description (str "Payload " (pr-str payload) " supplied via the "
                      (name (:param endpoint)) " "
                      (name (:style endpoint))
                      " parameter was returned un-encoded in the response "
                      "body of " (:path endpoint) ".")
    :repro [(str "curl '" (:path endpoint) "' with "
                 (name (:param endpoint)) "=" payload)
            "Inspect response body; payload appears verbatim"]
    :recommendation "Encode user-controlled values in error and search responses; never reflect raw input into HTML or JSON-embedded HTML."
    :evidence {:payload payload
               :param (:param endpoint)
               :status (:status resp)
               :body-excerpt (body-excerpt (:body resp))}}))

(defn- run-reflected-for-endpoint
  [target jar endpoint]
  (p/let [results (p/all
                   (for [payload xss-payloads]
                     (p/let [resp (http/request
                                   {:method (:method endpoint)
                                    :url (reflected-url target endpoint payload)
                                    :cookie-jar jar
                                    :timeout-ms request-timeout-ms})]
                       {:payload payload :resp resp})))]
    (->> results
         (filter (fn [{:keys [resp payload]}]
                   (payload-reflected? (:body resp) payload)))
         (mapv (fn [{:keys [payload resp]}]
                 (reflected-xss-finding endpoint payload resp))))))

(defn test-xss-reflected!
  "Runs the reflected-XSS probe across every reflected endpoint. Returns a
   promise of a finding-vector. `jar` may be nil; reflected endpoints will
   then receive 401s, which simply produce no findings."
  [{:keys [target jar]}]
  (p/let [per-endpoint (p/all
                        (for [endpoint reflected-endpoints]
                          (run-reflected-for-endpoint target jar endpoint)))]
    (vec (apply concat per-endpoint))))

;; ---------------------------------------------------------------------------
;; SQL injection.

(defn- sqli-finding-base
  [endpoint payload kind resp]
  {:category :input
   :endpoint (:path endpoint)
   :severity :high
   :repro [(str "Send " (-> endpoint :method name str/upper-case) " "
                (:path endpoint) " with "
                (name (:param endpoint)) "=" payload)
           "Observe SQL error / timing anomaly in response"]
   :recommendation "Use parameterised queries everywhere; never interpolate user input into SQL. Add input validation (numeric/UUID coercion) at the route boundary and strip database error messages from public responses."
   :evidence {:payload payload
              :param (:param endpoint)
              :status (:status resp)
              :duration-ms (:duration-ms resp)
              :body-excerpt (body-excerpt (:body resp))
              :detection kind}})

(defn- sqli-finding-error [endpoint payload resp]
  (f/make-finding
   (merge (sqli-finding-base endpoint payload :error-based resp)
          {:title (str "SQLi (error-based) in " (:path endpoint)
                       " via " (name (:param endpoint)))
           :description (str "Payload " (pr-str payload)
                             " produced a database-error fingerprint in the "
                             "response body, indicating raw concatenation into SQL.")})))

(defn- sqli-finding-timing [endpoint payload resp]
  (f/make-finding
   (merge (sqli-finding-base endpoint payload :timing resp)
          {:title (str "SQLi (timing-based) in " (:path endpoint)
                       " via " (name (:param endpoint)))
           :description (str "Payload " (pr-str payload)
                             " produced a response time of " (:duration-ms resp)
                             " ms (> " sql-timing-threshold-ms " ms), "
                             "matching the injected pg_sleep delay.")})))

(defn- sqli-finding-boolean [endpoint resp-truthy resp-falsy]
  (f/make-finding
   {:category :input
    :endpoint (:path endpoint)
    :title (str "SQLi (boolean-based) in " (:path endpoint)
                " via " (name (:param endpoint)))
    :severity :high
    :description (str "Sending '" (:truthy sqli-boolean-pair)
                      "' and '" (:falsy sqli-boolean-pair)
                      "' produced materially different response bodies "
                      "(sizes " (count (:body resp-truthy)) " vs "
                      (count (:body resp-falsy)) " bytes, both HTTP 200), "
                      "indicating the predicate is evaluated server-side.")
    :repro [(str "Send " (name (:method endpoint)) " " (:path endpoint)
                 " with " (name (:param endpoint)) "=" (:truthy sqli-boolean-pair))
            (str "Send " (name (:method endpoint)) " " (:path endpoint)
                 " with " (name (:param endpoint)) "=" (:falsy sqli-boolean-pair))
            "Diff response bodies"]
    :recommendation "Use parameterised queries everywhere; never interpolate user input into SQL."
    :evidence {:truthy-payload (:truthy sqli-boolean-pair)
               :falsy-payload (:falsy sqli-boolean-pair)
               :truthy-size (count (:body resp-truthy))
               :falsy-size (count (:body resp-falsy))
               :truthy-excerpt (body-excerpt (:body resp-truthy))
               :falsy-excerpt (body-excerpt (:body resp-falsy))}}))

(defn- request-with-payload!
  [target jar endpoint payload timeout-ms]
  (http/request {:method (:method endpoint)
                 :url (reflected-url target endpoint payload)
                 :cookie-jar jar
                 :timeout-ms timeout-ms}))

(defn- run-sqli-for-endpoint
  [target jar endpoint]
  (p/let [error-results (p/all
                         (for [payload sqli-payloads]
                           (p/let [resp (request-with-payload!
                                         target jar endpoint payload
                                         (if (str/includes? payload "pg_sleep")
                                           sql-timing-timeout-ms
                                           request-timeout-ms))]
                             {:payload payload :resp resp})))
          truthy (request-with-payload! target jar endpoint
                                        (:truthy sqli-boolean-pair)
                                        request-timeout-ms)
          falsy (request-with-payload! target jar endpoint
                                       (:falsy sqli-boolean-pair)
                                       request-timeout-ms)
          error-findings (->> error-results
                              (filter #(sql-error-detected? (-> % :resp :body)))
                              (mapv #(sqli-finding-error endpoint
                                                         (:payload %)
                                                         (:resp %))))
          timing-findings (->> error-results
                               (filter #(and (str/includes? (:payload %) "pg_sleep")
                                             (timing-anomaly? (-> % :resp :duration-ms))))
                               (mapv #(sqli-finding-timing endpoint
                                                           (:payload %)
                                                           (:resp %))))
          body-size-diff (Math/abs (- (count (:body truthy))
                                      (count (:body falsy))))
          boolean-findings (if (and (= 200 (:status truthy))
                                    (= 200 (:status falsy))
                                    (> body-size-diff 16))
                             [(sqli-finding-boolean endpoint truthy falsy)]
                             [])]
    (vec (concat error-findings timing-findings boolean-findings))))

(defn test-sqli!
  "Runs the SQLi probe across every reflected endpoint. Returns a promise of
   a finding-vector."
  [{:keys [target jar]}]
  (p/let [per-endpoint (p/all
                        (for [endpoint reflected-endpoints]
                          (run-sqli-for-endpoint target jar endpoint)))]
    (vec (apply concat per-endpoint))))

;; ---------------------------------------------------------------------------
;; Length validation.

(defn- length-finding-500 [endpoint field size resp]
  (f/make-finding
   {:category :input
    :endpoint (:path endpoint)
    :title (str "Server 500 on " size "-byte " (name field)
                " at " (:path endpoint))
    :severity :medium
    :description (str "Posting a " size "-byte string in the " (name field)
                      " field returned HTTP " (:status resp)
                      (when (stack-trace-present? (:body resp))
                        " with an unredacted stack trace in the body")
                      ". Length validation should reject oversize input with "
                      "413 or 400, not surface a 5xx.")
    :repro [(str "POST " (:path endpoint) " with " (name field)
                 "=<" size "-byte string>")
            "Observe HTTP 500 (and optionally a stack trace) in the response"]
    :recommendation "Enforce explicit length limits in the Zod schema (e.g., title.max(500)) and add an Express body-size limit; reject with 400 or 413 before the controller runs."
    :evidence {:size size
               :field field
               :status (:status resp)
               :stack-trace-leaked? (stack-trace-present? (:body resp))
               :body-excerpt (body-excerpt (:body resp))}}))

(defn- length-finding-accepted [endpoint field size resp]
  (f/make-finding
   {:category :input
    :endpoint (:path endpoint)
    :title (str "Endpoint accepts " size "-byte " (name field)
                " without rejection")
    :severity :low
    :description (str "POST to " (:path endpoint) " with a " size "-byte "
                      (name field)
                      " returned HTTP " (:status resp)
                      ". Accepting unbounded user input as a single field is a "
                      "data-integrity concern and amplifies later DoS surfaces.")
    :repro [(str "POST " (:path endpoint) " with " (name field)
                 "=<" size "-byte string>")
            "Observe a 2xx response"]
    :recommendation "Cap each user-controlled field at a documented maximum (e.g., title 500 chars) and reject anything larger with HTTP 400."
    :evidence {:size size
               :field field
               :status (:status resp)
               :body-excerpt (body-excerpt (:body resp))}}))

(defn- run-length-for-endpoint
  [target jar endpoint]
  (p/let [results (p/all
                   (for [field (:fields endpoint)
                         size length-sizes]
                     (p/let [body (substitute-payload
                                   (place-payload endpoint field)
                                   (build-string size))
                             outcome (exercise-write! target jar endpoint body)]
                       {:field field :size size :resp (:create outcome)})))]
    (->> results
         (mapcat (fn [{:keys [field size resp]}]
                   (cond
                     (server-error? (:status resp))
                     [(length-finding-500 endpoint field size resp)]

                     (and (>= size length-1mb)
                          (number? (:status resp))
                          (>= (:status resp) 200)
                          (< (:status resp) 300))
                     [(length-finding-accepted endpoint field size resp)]

                     :else [])))
         vec)))

(defn test-length!
  "Runs the length probe across every writable endpoint. Requires `jar`."
  [{:keys [target jar]}]
  (if-not jar
    (p/resolved [])
    (p/let [per-endpoint (p/all
                          (for [endpoint writable-endpoints]
                            (run-length-for-endpoint target jar endpoint)))]
      (vec (apply concat per-endpoint)))))

;; ---------------------------------------------------------------------------
;; Orchestration.

(defn- bootstrap-skip-finding
  "Mandatory :info finding when login fails. Documents the empty-state so the
   report is never silently blank."
  [target reason]
  (f/make-finding
   {:category :input
    :title "input probe could not bootstrap a session - write-tests skipped"
    :severity :info
    :endpoint "/api/auth/login"
    :description (str "Input probe could not authenticate against " target
                      " (" reason "). Stored-XSS and length probes were "
                      "skipped; reflected-XSS and SQLi probes still ran "
                      "(those endpoints will return 401 without a session, "
                      "yielding no findings).")
    :repro [(str "POST " target "/api/auth/login with the configured credentials")
            "Inspect the response body for the failure reason"]
    :recommendation "Re-run with --login email:password against a target seeded with credentials."}))

(defn- safely!
  "Wraps a probe-running thunk so a single failure does not abort the suite.
   Returns a promise resolving to a (possibly empty) vector of findings."
  [test-name thunk]
  (-> (p/do (thunk))
      (p/then (fn [v] (if (sequential? v) (vec v) [])))
      (p/catch (fn [e]
                 (js/console.error (str "input probe " test-name " errored: "
                                        (.-message e)))
                 []))))

(defn- login-failure-reason [login-result]
  (cond
    (:error login-result) (str "network error: "
                               (some-> login-result :error .-message))
    (zero? (:status login-result)) "no response"
    :else (str "HTTP " (:status login-result))))

(defn- run-families! [target jar]
  (let [ctx {:target target :jar jar}]
    (p/let [stored (safely! "test-xss-stored" #(test-xss-stored! ctx))
            reflected (safely! "test-xss-reflected" #(test-xss-reflected! ctx))
            sqli (safely! "test-sqli" #(test-sqli! ctx))
            length (safely! "test-length" #(test-length! ctx))]
      (vec (concat stored reflected sqli length)))))

(defn run-probe
  "Public entrypoint. Returns a Promise resolving to a seq of finding maps.

   Behaviour:
     1. If the orchestrator pre-bootstrapped a `:session-jar`, reuse it
        directly (no extra /api/auth/login traffic — important because
        Ship enforces 5/15min on the login endpoint).
     2. Otherwise, attempt our own login via `auth/login!`. On failure,
        emit one :info bootstrap finding, then run the families with a
        nil jar (write probes will produce errors-as-findings via the
        safely! wrapper).

   `config` keys consumed: `:target`, `:login`, `:session-jar`."
  [config]
  (let [target (:target config)
        shared-jar (:session-jar config)]
    (if shared-jar
      (run-families! target shared-jar)
      (let [creds (auth/resolve-creds config)]
        (-> (auth/login! target creds)
            (p/then
             (fn [login]
               (let [ok? (:ok login)
                     jar (when ok? (:jar login))]
                 (p/let [bootstrap (if ok?
                                     []
                                     [(bootstrap-skip-finding
                                       target
                                       (login-failure-reason login))])
                         core (run-families! target jar)]
                   (vec (concat bootstrap core))))))
            (p/catch
             (fn [e]
               [(bootstrap-skip-finding target
                                       (str "exception: " (.-message e)))])))))))
