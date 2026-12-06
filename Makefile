IMAGE ?= yubi-voiceaudit

.PHONY: run test bench local
run:            ## ONE COMMAND: build image + run end-to-end demo on sample data (~1 min). Report lands in ./out/report.html
	docker build -t $(IMAGE) . && docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)
test:           ## full test-suite inside the container
	docker build -t $(IMAGE) . && docker run --rm $(IMAGE) python -m pytest
bench:          ## 100k-call throughput benchmark (uses all CPUs)
	docker build -t $(IMAGE) . && docker run --rm -v "$(CURDIR)/benchmarks:/app/benchmarks" $(IMAGE) python -m voiceaudit bench --calls 100000
local:          ## no Docker: python >=3.11 only
	PYTHONPATH=src python3 -m voiceaudit demo
