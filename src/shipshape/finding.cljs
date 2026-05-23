(ns shipshape.finding
  (:require [shipshape.severity :as sev]))

(def categories
  #{:auth :websocket :input :deps :static-review})

(def required-keys
  #{:category :title :severity :description})

(defonce ^:private id-counter (atom 0))

(defn- next-id! []
  (str "F-" (-> (js/Date.now) (.toString 36)) "-" (swap! id-counter inc)))

(defn validate
  "Returns nil if the finding is valid, or a map of {:missing [...] :severity msg
   :category msg} listing problems otherwise."
  [f]
  (let [missing (vec (remove (set (keys f)) required-keys))
        bad-sev (when (and (contains? f :severity)
                           (not (sev/valid? (:severity f))))
                  (str "unknown severity: " (pr-str (:severity f))))
        bad-cat (when (and (contains? f :category)
                           (not (categories (:category f))))
                  (str "unknown category: " (pr-str (:category f))))]
    (when (or (seq missing) bad-sev bad-cat)
      (cond-> {}
        (seq missing) (assoc :missing missing)
        bad-sev (assoc :severity bad-sev)
        bad-cat (assoc :category bad-cat)))))

(defn valid? [f]
  (nil? (validate f)))

(defn make-finding
  "Builds a finding map. Required keys: :category (one of #{:auth :websocket
   :input :deps :static-review}), :title (string), :severity (severity keyword),
   :description (string). Optional: :endpoint, :repro, :evidence,
   :recommendation, :id, :timestamp. Throws if validation fails."
  [{:keys [category title severity description
           endpoint repro evidence recommendation id timestamp]}]
  (let [f (cond-> {:id (or id (next-id!))
                   :category category
                   :title title
                   :severity severity
                   :description description
                   :timestamp (or timestamp (.toISOString (js/Date.)))}
            endpoint (assoc :endpoint endpoint)
            repro (assoc :repro repro)
            evidence (assoc :evidence evidence)
            recommendation (assoc :recommendation recommendation))]
    (if-let [errors (validate f)]
      (throw (ex-info (str "invalid finding: " (pr-str errors))
                      {:finding f :errors errors}))
      f)))
