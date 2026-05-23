(ns shipshape.main
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.config :as config]
            [shipshape.probes :as probes]
            [shipshape.tui.runner :as runner]))

(defn print-help []
  (println "shipshapesec - security probe TUI for Ship")
  (println)
  (println "Usage: ./run.sh [options]")
  (println)
  (println "Options:")
  (println "  --target URL     HTTP base URL of the target (default: http://localhost:3000)")
  (println "  --ws URL         WebSocket base URL of the target (default: ws://localhost:3000)")
  (println "  --headless       Skip the TUI; stream findings to stdout")
  (println "  --only LIST      Comma-separated probe categories to run")
  (println "                   (auth, websocket, input, deps, static-review)")
  (println "  --out DIR        Report output directory (default: ./reports)")
  (println "  --ship-dir PATH  Path to Ship repo for npm audit (default: ../ship)")
  (println "  --login CREDS            Bootstrap admin login as email:password")
  (println "  --non-admin-login CREDS  Bootstrap non-admin login as email:password")
  (println "                           (used by the privilege-escalation probe)")
  (println "  --help, -h               Show this help"))

(defn- err-println [& args]
  (binding [*out* *err*]
    (apply println args)))

(defn- tty? []
  (some-> js/process .-stdout .-isTTY))

(defn- headless? [cfg]
  (or (:headless cfg) (not (tty?))))

(defn- print-config-banner [cfg]
  (println (str "shipshapesec: target=" (:target cfg)
                "  ws=" (:ws cfg)
                "  out=" (:out cfg)
                "  ship-dir=" (:ship-dir cfg))))

(defn dispatch!
  "Dispatches to the TUI or headless runner. The TUI takes responsibility
   for resolving probe selection itself (via the picker); the headless
   path resolves probes from `:only` here. Returns a promise resolving to
   the runner result map; exits the process when the promise settles."
  [cfg]
  (print-config-banner cfg)
  (-> (if (headless? cfg)
        (runner/run-headless cfg (probes/select (:only cfg)))
        (runner/run-tui cfg))
      (p/then (fn [{:keys [exit-code]}]
                (js/process.exit (or exit-code 0))))
      (p/catch (fn [err]
                 (err-println "shipshapesec: probe run failed:"
                              (some-> err .-message))
                 (js/process.exit 1)))))

(let [base (merge config/default-config (config/load-dotfile))
      {:keys [config errors]} (config/parse-args *command-line-args* base)
      bad-keys (probes/unknown-keys (:only config))]
  (cond
    (seq errors)
    (do (doseq [e errors] (err-println "error:" e))
        (err-println)
        (print-help)
        (js/process.exit 2))

    (:help config)
    (do (print-help)
        (js/process.exit 0))

    (seq bad-keys)
    (do (err-println "error: unknown --only categories:"
                     (str/join ", " (map name bad-keys)))
        (err-println "valid:" (str/join ", " (map name (probes/known-categories))))
        (js/process.exit 2))

    :else
    (dispatch! config)))
