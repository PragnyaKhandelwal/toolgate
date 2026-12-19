.PHONY: run report serve test shots clean

run:
	PYTHONPATH=. python3 -m toolgate.cli run --label canonical

report:
	PYTHONPATH=. python3 -m toolgate.cli report

serve:
	PYTHONPATH=. python3 -m toolgate.cli serve --port 8011

test:
	PYTHONPATH=. python3 -m unittest discover -s tests -v

shots:
	bash shots.sh

catalog:
	PYTHONPATH=. python3 -m toolgate.cli catalog

clean:
	rm -rf data/tmp data/toolgate.db data/runs/*.jsonl results/* toolgate/__pycache__ tests/__pycache__
