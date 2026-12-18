// Installed inside the pinned Gravis D3 document after it creates the SVG.
function installViewport() {
    window.graphViewport?.dispose();
    const {svg, view, zoom, nodeGroups, edgeGroups, nodeLabelGroups} = state.currentGraphParts;
    const {graphContainer, detailsToggleDiv, menuToggleDiv, tooltipContainer} = ui.elements;
    const simulation = ui.composites.graph.simulationManager.simulation;
    const prefersStill = matchMedia("(prefers-reduced-motion: reduce)");
    const nodes = state.shownData.nodes;
    let autoFit = true;
    let frame = 0;

    function toggle(element, name, expanded) {
        element.setAttribute("role", "button");
        element.setAttribute("aria-label", name);
        element.tabIndex = 0;
        const update = () => element.setAttribute("aria-expanded", expanded());
        element.addEventListener("click", update);
        element.onkeydown = event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                element.click();
            }
        };
        update();
    }
    toggle(menuToggleDiv, "Appearance", () => state.showMenu);
    toggle(detailsToggleDiv, "Details", () => state.showDetails);
    if (!ui.elements.detailsBody.textContent.trim()) ui.elements.detailsBody.replaceChildren();
    function openDetails() {
        if (!state.showDetails) detailsToggleDiv.click();
    }
    nodeGroups.on("click.details", openDetails);
    edgeGroups.on("click.details", openDetails);

    const controls = document.createElement("div");
    controls.className = "viewport-controls";
    const percent = document.createElement("output");
    percent.setAttribute("aria-label", "Zoom");
    function zoomButton(title, symbol, factor) {
        const button = document.createElement("button");
        button.textContent = symbol;
        button.title = title;
        button.setAttribute("aria-label", title);
        button.onclick = () => {
            autoFit = false;
            svg.interrupt();
            const target = prefersStill.matches ? svg : svg.transition().duration(150);
            target.call(zoom.scaleBy, factor);
        };
        return button;
    }
    controls.append(zoomButton("Zoom out", "−", 0.8), percent, zoomButton("Zoom in", "+", 1.25));
    graphContainer.append(controls);

    // Gradients are shared by color, with the original border reserved for annotations.
    const gradients = svg.append("defs");
    const colors = new Map();
    function decorate() {
        nodeGroups.selectAll("circle").each(function(node) {
            if (!colors.has(node.color)) {
                const id = "surface-" + colors.size;
                colors.set(node.color, id);
                const gradient = gradients.append("radialGradient").attr("id", id);
                for (const [offset, opacity] of [[0, 1], [0.43, 1], [0.49, 0.15], [1, 0.32]]) {
                    gradient.append("stop").attr("offset", offset)
                        .attr("stop-color", node.color).attr("stop-opacity", opacity);
                }
            }
            this.setAttribute("fill", "url(#" + colors.get(node.color) + ")");
            if (node.border_color === "#e2e8f0") this.setAttribute("stroke", node.color);
        });
    }

    // Keep captions legible at overview scale. Reserve screen space in small
    // cells so a dense view doesn't require pairwise label comparisons.
    function arrangeLabels() {
        if (!state.showNodeLabels || !state.currentGraphParts.nodeLabel) return;
        const k = d3.zoomTransform(svg.node()).k;
        const occupied = new Set();
        function cells(box) {
            const keys = [];
            if (!box.width || box.right < 0 || box.bottom < 0 ||
                box.left > innerWidth || box.top > innerHeight) return keys;
            for (let x = Math.floor(box.left / 8); x <= box.right / 8; x++) {
                for (let y = Math.floor(box.top / 8); y <= box.bottom / 8; y++) {
                    keys.push(x + "," + y);
                }
            }
            return keys;
        }
        nodeLabelGroups.selectAll("text")
            .style("font-size", i => Math.max(11 / k, nodes[i].label_size) + "px")
            .attr("dy", i => nodes[i].size_half + Math.max(11 / k, nodes[i].label_size) + 2);
        const labels = nodeLabelGroups.nodes();
        const bounds = labels.map(label => label.getBoundingClientRect());
        const circles = nodeGroups.nodes().map(node => node.getBoundingClientRect());
        // Reserve nodes as well as labels. A caption may touch its own node.
        const dots = new Map();
        circles.forEach((box, i) => {
            for (const key of cells(box)) dots.set(key, i);
        });
        labels.forEach((label, i) => {
            const keys = cells(bounds[i]);
            const overlaps = keys.some(key => occupied.has(key) ||
                (dots.has(key) && dots.get(key) !== i));
            label.style.visibility = overlaps ? "hidden" : "";
            if (!overlaps) for (const key of keys) occupied.add(key);
        });
    }

    function fit() {
        if (!graphContainer.clientWidth || !graphContainer.clientHeight) return;
        nodeLabelGroups.selectAll("text").style("font-size", null)
            .attr("dy", i => nodes[i].relative_label_placement);
        const box = view.node().getBBox();
        if (!(box.width > 0 && box.height > 0)) return;
        const width = graphContainer.clientWidth;
        const height = graphContainer.clientHeight;
        const k = Math.max(0.01, Math.min(1.65, (width - 86) / box.width, (height - 110) / box.height));
        const transform = d3.zoomIdentity.translate(width / 2, height / 2)
            .scale(k).translate(-box.x - box.width / 2, -box.y - box.height / 2);
        svg.interrupt().call(zoom.transform, transform);
    }

    function scheduleFit() {
        if (frame || !autoFit) return;
        frame = requestAnimationFrame(() => {
            frame = 0;
            if (autoFit) fit();
        });
    }
    // Qt owns these two visibility switches. Keep the graph and its zoom
    // intact when a layer changes, including while the document is loading.
    function syncLayers() {
        if (!window.graphLayers) return;
        const {nodeLabelCheckbox, edgeCheckbox} = ui.elements;
        const {nodeLabelMainGroup, edgeMainGroup, nodeLabel} = state.currentGraphParts;
        nodeLabelCheckbox.parentElement.style.display = "none";
        edgeCheckbox.parentElement.style.display = "none";
        state.showNodeLabels = nodeLabelCheckbox.checked = window.graphLayers.labels;
        state.showEdges = edgeCheckbox.checked = window.graphLayers.relations;
        nodeLabelMainGroup.style("display", state.showNodeLabels ? null : "none");
        edgeMainGroup.style("display", state.showEdges ? null : "none");
        if (nodeLabel) {
            ui.composites.graph.updateAllActiveElementPositions();
            arrangeLabels();
        }
    }
    zoom.scaleExtent([0.01, 6]).on("zoom.viewport", event => {
        if (event.sourceEvent) autoFit = false;
        percent.textContent = Math.round(event.transform.k * 100) + "%";
    }).on("end.viewport", arrangeLabels);
    nodeGroups.on("pointermove.viewport", event => {
        if (event.buttons) autoFit = false;
    });
    const resize = new ResizeObserver(scheduleFit);
    resize.observe(graphContainer);
    const tooltip = new MutationObserver(() => {
        const box = tooltipContainer.getBoundingClientRect();
        if (box.right > innerWidth) {
            tooltipContainer.style.left = Math.max(0, innerWidth - box.width - 8) + "px";
        }
        if (box.bottom > innerHeight) {
            tooltipContainer.style.top = Math.max(0, innerHeight - box.height - 8) + "px";
        }
    });
    tooltip.observe(tooltipContainer, {childList: true});

    // Large documents create their shapes only when the initial layout settles.
    // Let the first force iterations settle before framing a small graph.
    if (nodes.length <= Math.min(150, state.largeGraphThreshold) && state.layoutAlgorithmActive) {
        simulation.tick(prefersStill.matches ? 300 : 90);
        ui.composites.graph.updateAllActiveElementPositions();
    }
    decorate();
    syncLayers();
    scheduleFit();
    simulation.on("end.viewport", () => {
        decorate();
        if (autoFit) scheduleFit();
        else arrangeLabels();
    });
    window.graphViewport = {
        syncLayers,
        fit() {
            autoFit = true;
            fit();
        },
        dispose() {
            cancelAnimationFrame(frame);
            resize.disconnect();
            tooltip.disconnect();
            simulation.on("end.viewport", null);
        },
    };
}
