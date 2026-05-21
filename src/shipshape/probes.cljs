(ns shipshape.probes
  "Probe registry and selection helpers. Maps each finding category to the
   probe-fn that produces findings of that category. Probe-fns carry
   `:probe-name` metadata on the function value so the TUI runner can label
   dashboard rows."
  (:require [shipshape.probes.auth :as auth]
            [shipshape.probes.deps :as deps]
            [shipshape.probes.input :as input]
            [shipshape.probes.static-review :as static-review]
            [shipshape.probes.websocket :as websocket]))

(def ^:private display-order
  ;; static-review runs last because its rate-limit burst against
  ;; /api/auth/login burns Ship's actual rate-limit window (5/15min) and
  ;; would otherwise lock out the auth/input/websocket probes that try to
  ;; bootstrap a session.
  [:auth :input :websocket :deps :static-review])

(def registry
  "Map from category keyword to probe-fn. Each value is tagged with
   `^{:probe-name <keyword>}` meta on the function value so
   `(meta probe-fn)` returns the label."
  {:auth          (with-meta auth/run-probe {:probe-name :auth})
   :deps          (with-meta deps/run-probe {:probe-name :deps})
   :input         (with-meta input/run-probe {:probe-name :input})
   :static-review (with-meta static-review/run-probe {:probe-name :static-review})
   :websocket     (with-meta websocket/run-probe {:probe-name :websocket})})

(defn select
  "Returns a vector of probe-fns from the registry in display order. When
   `only-keys` is nil or empty, returns all probes. Otherwise filters to
   the categories present in `only-keys` (a set or seq)."
  [only-keys]
  (let [wanted (if (seq only-keys)
                 (set only-keys)
                 (set display-order))]
    (vec (keep #(when (wanted %) (registry %)) display-order))))

(defn unknown-keys
  "Returns a vector of categories in `only-keys` that aren't in the registry.
   Empty when all are known or `only-keys` is nil."
  [only-keys]
  (vec (remove (set (keys registry)) (or only-keys []))))

(defn known-categories
  "Returns the seq of categories the registry can run, in display order."
  []
  display-order)
