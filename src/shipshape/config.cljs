(ns shipshape.config
  (:require [clojure.string :as str]))

(def default-config
  {:target "http://localhost:3000"
   :ws "ws://localhost:3000"
   :headless false
   :only nil
   :out "./reports"
   :ship-dir "../ship"
   :login nil
   :non-admin-login nil
   :help false})

(def ^:private value-flags
  #{"--target" "--ws" "--out" "--only" "--login" "--non-admin-login" "--ship-dir"})

(def ^:private bool-flags
  #{"--headless" "--help"})

(def ^:private aliases
  {"-h" "--help"})

(defn- flag->key [flag]
  (keyword (subs flag 2)))

(defn- parse-only [v]
  (->> (str/split v #",")
       (map str/trim)
       (remove str/blank?)
       (map keyword)
       set))

(defn parse-args
  "Parse a sequence of CLI arguments into a config map.
   Returns {:config <merged-map>, :errors <vector-of-strings>}.
   The config map is always populated with defaults; errors is empty on success."
  [args]
  (loop [remaining (vec args)
         config default-config
         errors []]
    (if (empty? remaining)
      {:config config :errors errors}
      (let [raw (first remaining)
            arg (get aliases raw raw)]
        (cond
          (bool-flags arg)
          (recur (rest remaining)
                 (assoc config (flag->key arg) true)
                 errors)

          (value-flags arg)
          (if-let [v (second remaining)]
            (let [parsed (if (= arg "--only") (parse-only v) v)]
              (recur (drop 2 remaining)
                     (assoc config (flag->key arg) parsed)
                     errors))
            (recur (rest remaining)
                   config
                   (conj errors (str "missing value for " arg))))

          :else
          (recur (rest remaining)
                 config
                 (conj errors (str "unknown argument: " raw))))))))
