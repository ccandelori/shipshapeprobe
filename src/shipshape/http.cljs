(ns shipshape.http
  (:require [clojure.string :as str]
            [promesa.core :as p]))

(defonce ^:private fetch-impl
  (atom (fn [url opts] (js/globalThis.fetch url opts))))

(defn set-fetch!
  "Test-only seam: replaces the underlying fetch implementation. Returns the
   previous implementation so callers can restore it. A replacement must
   accept (url, js-options-object) and return a Promise of a Response-like
   object exposing :status, :url, :headers (Headers-like with .get and an
   optional .getSetCookie), and a .text() method returning a Promise<string>."
  [f]
  (let [prev @fetch-impl]
    (reset! fetch-impl f)
    prev))

(defn new-jar []
  (atom {}))

(defn- url->host [url]
  (-> (js/URL. url) .-host))

(defn- parse-cookie-attrs [parts]
  (reduce (fn [acc part]
            (let [[k v] (str/split part #"=" 2)
                  kk (-> k str/trim str/lower-case)]
              (cond
                (str/blank? kk) acc
                v (assoc acc (keyword kk) (str/trim v))
                :else (assoc acc (keyword kk) true))))
          {}
          parts))

(defn- parse-set-cookie [header-value]
  (let [parts (map str/trim (str/split header-value #";"))
        [name=val & attr-parts] parts]
    (when name=val
      (let [[cookie-name cookie-val] (str/split name=val #"=" 2)]
        (when (and cookie-name cookie-val (not (str/blank? cookie-name)))
          {:name (str/trim cookie-name)
           :value cookie-val
           :attrs (parse-cookie-attrs attr-parts)})))))

(defn- set-cookie-values
  "Fetch may expose Set-Cookie either via Headers.getSetCookie() (array, Node 20+)
   or Headers.get('set-cookie') (single, comma-joined). Prefer the array form."
  [headers]
  (cond
    (nil? headers) []

    (fn? (.-getSetCookie headers))
    (vec (.getSetCookie headers))

    :else
    (let [single (.get headers "set-cookie")]
      (if single [single] []))))

(defn absorb-set-cookie!
  "Reads Set-Cookie headers from a fetch Response and stores each cookie in
   the jar under the response URL's host. Mutates and returns the jar."
  [jar response]
  (let [headers (.-headers response)
        url (.-url response)
        host (when (and url (not (str/blank? url))) (url->host url))]
    (when host
      (doseq [raw (set-cookie-values headers)
              :let [parsed (parse-set-cookie raw)]
              :when parsed]
        (swap! jar assoc-in [host (:name parsed)]
               {:value (:value parsed) :attrs (:attrs parsed)})))
    jar))

(defn jar->cookie-header
  "Builds a Cookie request header for the given URL from the jar.
   Returns nil if no cookies are stored for the URL's host."
  [jar url]
  (let [host (url->host url)
        cookies (get @jar host)]
    (when (seq cookies)
      (->> cookies
           (map (fn [[n {:keys [value]}]] (str n "=" value)))
           (str/join "; ")))))

(defn- encode-body [body headers]
  (cond
    (nil? body) [nil headers]
    (string? body) [body headers]
    (map? body) [(js/JSON.stringify (clj->js body))
                 (assoc headers "content-type" "application/json")]
    :else [body headers]))

(defn- headers->map
  "Converts a fetch Headers object to a Clojure map keyed by lower-cased
   header name. Uses `Headers.entries()` rather than `.forEach` because
   `forEach`'s callback is called with three args (value, key, parent) and
   fixed-arity ClojureScript fns silently drop iterations when the
   underlying JS arity-check trips."
  [headers]
  (->> (js/Array.from (.entries headers))
       (reduce (fn [acc pair]
                 (assoc acc (str/lower-case (aget pair 0)) (aget pair 1)))
               {})))

(defn- normalize-headers [headers]
  (into {} (map (fn [[k v]] [(str/lower-case (name k)) v])) headers))

(defn request
  "Performs an HTTP request via Node's fetch. Returns a Promise resolving to:
     {:status int :headers map :body str :duration-ms int :error nil-or-throwable}

   Options:
     :method            keyword (:get :post :put :delete :patch :head). Required.
     :url               string. Required.
     :headers           map of string-or-keyword -> string. Optional.
     :body              string or map (auto JSON-encoded). Optional.
     :cookie-jar        atom from (new-jar). Optional; cookies are sent and absorbed.
     :follow-redirects? boolean. Default false.
     :timeout-ms        number, ms. Default 5000. 0 or negative disables the timer.

   Network and timeout errors are captured into :error rather than thrown."
  [{:keys [method url headers body cookie-jar follow-redirects? timeout-ms]
    :or {headers {} follow-redirects? false timeout-ms 5000}}]
  (let [start (js/Date.now)
        method-str (-> method name str/upper-case)
        [encoded-body headers-with-ct] (encode-body body (normalize-headers headers))
        cookie-header (when cookie-jar (jar->cookie-header cookie-jar url))
        final-headers (cond-> headers-with-ct
                        cookie-header (assoc "cookie" cookie-header))
        opts (cond-> #js {:method method-str
                          :headers (clj->js final-headers)
                          :redirect (if follow-redirects? "follow" "manual")}
               encoded-body (doto (aset "body" encoded-body)))
        fetch-fn @fetch-impl
        fetch-promise (p/do! (fetch-fn url opts))
        timed (if (and timeout-ms (pos? timeout-ms))
                (p/race [fetch-promise (-> (p/delay timeout-ms ::timeout))])
                fetch-promise)]
    (-> timed
        (p/then (fn [resp]
                  (if (= resp ::timeout)
                    {:status 0
                     :headers {}
                     :body ""
                     :duration-ms (- (js/Date.now) start)
                     :error (ex-info "request timed out"
                                     {:url url :timeout-ms timeout-ms})}
                    (p/let [body-text (.text resp)]
                      (when cookie-jar (absorb-set-cookie! cookie-jar resp))
                      {:status (.-status resp)
                       :headers (headers->map (.-headers resp))
                       :body body-text
                       :duration-ms (- (js/Date.now) start)
                       :error nil}))))
        (p/catch (fn [err]
                   {:status 0
                    :headers {}
                    :body ""
                    :duration-ms (- (js/Date.now) start)
                    :error err})))))
