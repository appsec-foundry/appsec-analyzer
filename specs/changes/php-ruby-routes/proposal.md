---
reason: The route inventory had no reader for PHP, Ruby and Go. In saved assessments of DVWA and RailsGoat it held no route, and 6 of 60 and 0 of 40 findings named a request. Checks that work route by route did not run there.
affected_ids: [REQ-059, REQ-003]
compatibility: Assessments and scores of PHP and Ruby repositories can change and are only partly comparable with earlier runs. The route inventory has the additional framework values sinatra, symfony, slim and php; validators with a saved copy of its schema need the current one. Results for the languages read before stay the same.
verification: Cover each framework with its prefixes, resource options, unknown parts and excluded code. Compare Rails paths with the list Rails itself prints. Run make check-specs and the offline Analyzer gate. No model run.
---

# Find entry points in PHP and Ruby applications

On 2026-12-27 the user approved the text of REQ-059 with its acceptance points and the recommended order: PHP and Ruby first, Go later. Until then Go route files stay a reported gap, and the requirement is met in part.

The user was told these risks. Reading routes needs no model, but more routes mean that quick and standard runs examine more files, so they cost more, within the budget, and send more source to the model. Findings and scores can change. How many findings gain a request shows only in a run with a model, which has not taken place. The test suite has no Go application.

The Rails reader was compared with the router of Rails 7.2: all 135 routes of RailsGoat matched. The Laravel, Symfony and Slim readers were not compared with their frameworks; tests with fixed expected routes cover them. On DVWA the inventory went from 0 to 55 routes, on RailsGoat from 0 to 53, because it leaves out resource actions no controller serves.
