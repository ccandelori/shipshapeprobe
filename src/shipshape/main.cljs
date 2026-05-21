(ns shipshape.main
  (:require [shipshape.config :as config]))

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
  (println "  --login CREDS    Bootstrap login as email:password")
  (println "  --help, -h       Show this help"))

(defn- print-config [cfg]
  (println "Resolved configuration:")
  (doseq [[k v] (sort-by (comp name key) cfg)]
    (println (str "  --" (name k) " = " (pr-str v)))))

(let [{:keys [config errors]} (config/parse-args *command-line-args*)]
  (cond
    (seq errors)
    (do (doseq [e errors] (binding [*out* *err*] (println "error:" e)))
        (binding [*out* *err*] (println))
        (print-help)
        (js/process.exit 2))

    (:help config)
    (do (print-help)
        (js/process.exit 0))

    :else
    (do (print-config config)
        (println)
        (println "shipshapesec: probe dispatch not yet implemented.")
        (js/process.exit 0))))
