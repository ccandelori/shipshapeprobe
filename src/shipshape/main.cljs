(ns shipshape.main)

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
  (println "                   (static-review, auth, websocket, input, deps, rate-limit)")
  (println "  --out DIR        Report output directory (default: ./reports)")
  (println "  --ship-dir PATH  Path to Ship repo for npm audit (default: ../ship)")
  (println "  --login CREDS    Bootstrap login as email:password")
  (println "  --help, -h       Show this help"))

(let [args (vec *command-line-args*)]
  (cond
    (some #{"--help" "-h"} args)
    (do (print-help)
        (js/process.exit 0))

    :else
    (do (println "shipshapesec: scaffold only - probes not yet implemented.")
        (println "Run with --help for usage.")
        (js/process.exit 0))))
